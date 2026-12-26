package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var errSwapIncomplete = errors.New("portable root exchange requires recovery; pending data was retained")

type runtimeIdentity struct {
	PID int `json:"pid"`
}

func (u *updater) apply() (int, error) {
	if _, err := os.Stat(u.pending); err == nil {
		return u.recover()
	} else if !errors.Is(err, os.ErrNotExist) {
		return 1, err
	}
	if u.applicationRunning() && !canUpdateWhileRunning() {
		return 1, errors.New("stop the Windows portable runtime before applying an update")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	metadata, err := u.resolveRelease(ctx)
	if err != nil {
		return 1, err
	}
	checkState, err := u.stateForMetadata(metadata)
	if err != nil {
		return 1, err
	}
	if !checkState.Available {
		if err := u.emitState(checkState); err != nil {
			return 1, err
		}
		return 0, nil
	}

	selection, err := u.loadPrograms()
	current := selection.Active.Build
	if err != nil {
		return 1, fmt.Errorf("read current portable identity: %w", err)
	}
	archivePath, downloadSource, err := u.downloadRelease(ctx, metadata)
	if err != nil {
		return 1, err
	}
	defer os.Remove(archivePath)
	metadata.DownloadSource = downloadSource
	candidateRoot, err := u.extractCandidate(archivePath)
	if err != nil {
		return 1, err
	}
	defer func() {
		if _, pendingErr := os.Stat(u.pending); errors.Is(pendingErr, os.ErrNotExist) {
			_ = os.RemoveAll(filepath.Dir(candidateRoot))
		}
	}()

	candidate, err := readBuildInfo(candidateRoot)
	if err != nil {
		return 1, fmt.Errorf("read candidate portable identity: %w", err)
	}
	if candidate.Version != metadata.Version || candidate.Revision != metadata.Revision || candidate.BuildDate != metadata.BuildDate {
		return 1, errors.New("candidate BUILD-INFO.json does not match the selected stable Release manifest")
	}
	program, err := u.publishProgram(candidateRoot, candidate)
	if err != nil {
		return 1, err
	}
	if err := u.validateRuntime(program, candidate, false); err != nil {
		return 1, fmt.Errorf("candidate program rejected before activation: %w", err)
	}
	if selection.Active.Kind == "origin" && selection.Previous.Kind == "" && strings.HasPrefix(candidate.Version, "v2.") {
		if u.applicationRunning() {
			return 1, errors.New("stop the legacy portable runtime before adopting this directory")
		}
		err = u.bootstrapLegacy(candidateRoot, current, candidate)
	} else {
		err = u.selectPrograms(programRef{Kind: "version", Build: candidate}, selection.Active)
	}
	if err != nil {
		return 1, err
	}
	state := u.baseState()
	state.State = "installed"
	state.LatestVersion = candidate.Version
	state.MetadataSource = metadata.MetadataSource
	state.DownloadSource = downloadSource
	state.Message = fmt.Sprintf("Installed stable Release %s.", candidate.Version)
	state.RestartRequired = u.applicationRunning()
	if err := u.emitState(state); err != nil {
		return updaterExitChanged, err
	}
	u.logf("installed %s revision %s", candidate.Version, candidate.Revision)
	return updaterExitChanged, nil
}

func (u *updater) clearPending() error {
	if err := os.Remove(u.pending); err != nil {
		return err
	}
	return syncDirectory(u.stateDir)
}

func (u *updater) finalizeAppliedRoot(oldRoot string) error {
	rollbackRoot := u.rollbackRoot()
	rollbackParent := filepath.Dir(rollbackRoot)
	if err := os.MkdirAll(rollbackParent, 0o700); err != nil {
		return err
	}
	// Only used when completing a pending transaction from the v1 updater.
	// An earlier rollback directory could itself contain old user data.
	if _, err := os.Lstat(rollbackRoot); err == nil {
		saved, err := os.MkdirTemp(u.stateDir, "retained-legacy-")
		if err != nil {
			return err
		}
		if err = os.Rename(rollbackRoot, filepath.Join(saved, "SubConverter-Extended")); err != nil {
			return err
		}
		if err = syncDirectory(saved); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(oldRoot, rollbackRoot); err != nil {
		return fmt.Errorf("retain previous portable root for rollback: %w", err)
	}
	return syncExchangeParents(oldRoot, rollbackRoot)
}

func (u *updater) rollback() (int, error) {
	if _, err := os.Stat(u.pending); err == nil {
		return u.recover()
	} else if !errors.Is(err, os.ErrNotExist) {
		return 1, err
	}
	if u.applicationRunning() && !canUpdateWhileRunning() {
		return 1, errors.New("stop the Windows portable runtime before rolling back")
	}
	s, err := u.loadPrograms()
	if err != nil {
		return 1, err
	}
	if !validRef(s.Previous) {
		return 1, errors.New("no previously selected program")
	}
	previous, err := u.programPath(s.Previous)
	if err != nil {
		return 1, err
	}
	current, rollbackInfo := s.Active.Build, s.Previous.Build
	if err = u.validateRuntime(previous, rollbackInfo, s.Previous.Kind == "origin"); err != nil {
		return 1, fmt.Errorf("rollback program rejected before activation: %w", err)
	}
	if err = u.selectPrograms(s.Previous, s.Active); err != nil {
		return 1, err
	}
	state := u.baseState()
	state.State = "rolled_back"
	state.LatestVersion = current.Version
	state.Message = fmt.Sprintf("Rolled back to %s.", rollbackInfo.Version)
	state.RestartRequired = u.applicationRunning()
	if err := u.emitState(state); err != nil {
		return updaterExitChanged, err
	}
	u.logf("rolled back from %s to %s", current.Version, rollbackInfo.Version)
	return updaterExitChanged, nil
}

func (u *updater) transactionLocation(tx pendingTransaction) (string, error) {
	var expected string
	switch tx.Phase {
	case "prepared", "exchanged":
		expected = filepath.Join(u.stateDir, "staging", "SubConverter-Extended")
	case "rollback-prepared", "rollback-exchanged":
		expected = u.rollbackRoot()
	default:
		return "", errors.New("invalid portable transaction phase")
	}
	if tx.CandidateRoot != expected {
		return "", errors.New("unexpected portable transaction location")
	}
	return expected, nil
}

// A regular version switch has just one commit point: active.json.
// pending.json is consumed only for recovery of pre-layout installations.
func (u *updater) recover() (int, error) {
	var pending pendingTransaction
	if err := readJSONFile(u.pending, maxStateFileSize, &pending); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 1, fmt.Errorf("read pending portable update: %w", err)
	}
	if pending.Schema != stateSchema || pending.Root != u.root || pending.CandidateRoot == "" {
		return 1, errors.New("pending portable update metadata is invalid")
	}
	expected, err := u.transactionLocation(pending)
	if err != nil {
		return 1, err
	}
	if info, err := os.Lstat(filepath.Dir(expected)); err == nil && !info.IsDir() {
		return 1, errors.New("pending portable parent is not a directory")
	}
	if err := repairInterruptedSwap(u.root, pending.CandidateRoot); err != nil {
		return 1, fmt.Errorf("repair interrupted portable root exchange: %w", err)
	}
	rootInfo, rootErr := readBuildInfo(u.root)
	candidateInfo, candidateErr := readBuildInfo(pending.CandidateRoot)

	rootIsNew := rootErr == nil && rootInfo == pending.New
	rootIsOld := rootErr == nil && rootInfo == pending.Old
	candidateIsNew := candidateErr == nil && candidateInfo == pending.New
	candidateIsOld := candidateErr == nil && candidateInfo == pending.Old

	if rootIsOld && candidateIsNew {
		// The old installer had not committed. Keep the original installation
		// in place and let the operator retry the upgrade from this version.
		if err := u.clearPending(); err != nil {
			return 1, err
		}
		return 0, nil
	}
	oldRoot := pending.CandidateRoot
	rollback := strings.HasPrefix(pending.Phase, "rollback-")
	finalized := false
	if rootIsNew && !candidateIsOld && !rollback {
		if _, err := os.Lstat(oldRoot); errors.Is(err, os.ErrNotExist) {
			retained, err := u.currentBuildInfo(u.rollbackRoot())
			if err == nil && retained == pending.Old {
				oldRoot = u.rollbackRoot()
				candidateIsOld = true
				finalized = true
			}
		}
	}
	if !rootIsNew || !candidateIsOld {
		return 1, errors.New("cannot safely reconcile the pending portable update roots")
	}
	program := filepath.Join(u.root, bundledRuntime)
	if err := u.validateRuntime(program, pending.New, false); err != nil {
		if rollbackErr := atomicSwapDirectories(u.root, oldRoot); rollbackErr != nil {
			return 1, fmt.Errorf("legacy validation failed: %v; recovery failed: %w", err, rollbackErr)
		}
		if cleanup := u.clearPending(); cleanup != nil {
			return 1, cleanup
		}
		return 1, fmt.Errorf("legacy validation failed, previous installation restored: %w", err)
	}
	if ok, err := recordLegacyAdoption(u.root); err != nil {
		return 1, err
	} else if !ok {
		return 1, errors.New("missing legacy adoption record")
	}
	if finalized {
		if err := syncDirectory(filepath.Dir(pending.CandidateRoot)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 1, err
		}
		if err := syncDirectory(filepath.Dir(oldRoot)); err != nil {
			return 1, err
		}
	} else if !rollback {
		if err := u.finalizeAppliedRoot(oldRoot); err != nil {
			return 1, err
		}
	}
	if err := u.clearPending(); err != nil {
		return 1, err
	}
	if _, err := u.finishAdoption(); err != nil {
		return 1, err
	}
	state := u.baseState()
	state.State = "recovered"
	state.LatestVersion = pending.New.Version
	state.Message = fmt.Sprintf("Recovered and validated portable Release %s.", pending.New.Version)
	if err := u.emitState(state); err != nil {
		return updaterExitChanged, err
	}
	u.logf("recovered pending transaction to %s", pending.New.Version)
	return updaterExitChanged, nil
}

func syncExchangeParents(left, right string) error {
	if err := syncDirectory(filepath.Dir(left)); err != nil {
		return err
	}
	if filepath.Dir(left) != filepath.Dir(right) {
		return syncDirectory(filepath.Dir(right))
	}
	return nil
}

func repairInterruptedSwap(root, candidate string) error {
	exchangeOld := candidate + ".exchange-old"
	if _, err := os.Lstat(exchangeOld); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var pending pendingTransaction
	if err := readJSONFile(filepath.Join(root+".update", "pending.json"), maxStateFileSize, &pending); err != nil {
		return err
	}
	if pending.Schema != stateSchema || pending.Root != root || pending.CandidateRoot != candidate {
		return errors.New("interrupted exchange does not match the pending transaction")
	}
	identity := func(path string) (buildInfo, bool, error) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return buildInfo{}, false, nil
		}
		if err != nil || !info.IsDir() {
			return buildInfo{}, false, fmt.Errorf("exchange path must be a real directory: %s: %v", path, err)
		}
		var build buildInfo
		if err := readJSONFile(filepath.Join(path, "BUILD-INFO.json"), maxStateFileSize, &build); err != nil {
			return buildInfo{}, false, err
		}
		if err := validateBuildInfo(build); err != nil {
			return buildInfo{}, false, err
		}
		if build != pending.Old && build != pending.New {
			return buildInfo{}, false, fmt.Errorf("unrecognized interrupted exchange identity: %s", path)
		}
		return build, true, nil
	}
	oldBuild, _, err := identity(exchangeOld)
	if err != nil {
		return err
	}
	rootBuild, rootExists, err := identity(root)
	if err != nil {
		return err
	}
	candidateBuild, candidateExists, err := identity(candidate)
	if err != nil {
		return err
	}
	switch {
	case !rootExists && candidateExists && oldBuild != candidateBuild:
		// Restore the pre-exchange layout; recover then validates before retrying.
		if err := os.Rename(exchangeOld, root); err != nil {
			return err
		}
	case rootExists && !candidateExists && oldBuild != rootBuild:
		if err := os.Rename(exchangeOld, candidate); err != nil {
			return err
		}
	default:
		return fmt.Errorf("ambiguous interrupted portable exchange: root=%t candidate=%t", rootExists, candidateExists)
	}
	return syncExchangeParents(root, candidate)
}

func (u *updater) extractCandidate(archivePath string) (string, error) {
	stagingRoot := filepath.Join(u.stateDir, "staging")
	if err := os.RemoveAll(stagingRoot); err != nil {
		return "", err
	}
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		return "", err
	}
	candidateRoot, err := extractPortableArchive(archivePath, stagingRoot)
	if err != nil {
		return "", err
	}
	if err := validateCandidateLayout(candidateRoot); err != nil {
		return "", err
	}
	if err := syncDirectory(stagingRoot); err != nil {
		return "", err
	}
	return candidateRoot, nil
}

func pathWithin(root, target string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(rootAbs, targetAbs)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func (u *updater) applicationRunning() bool {
	content, err := os.ReadFile(filepath.Join(u.stateDir, "runtime.json"))
	if err != nil || len(content) > int(maxStateFileSize) {
		return false
	}
	var identity runtimeIdentity
	if json.Unmarshal(content, &identity) != nil || identity.PID < 1 {
		return false
	}
	return processAlive(identity.PID)
}

func probePreferences(dir string) (string, error) {
	pref := filepath.Join(dir, "pref.ini")
	if err := os.WriteFile(pref, []byte("[common]\ndefault_external_config=local.ini\n[advanced]\nenable_cache=false\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "local.ini"), []byte("[custom]\nenable_rule_generator=false\n"), 0o600); err != nil {
		return "", err
	}
	return pref, nil
}

func (u *updater) validateRuntime(root string, expected buildInfo, origin bool) error {
	// No probing against an operator's preferences, imported files, jobs or
	// statistics. A failed check cannot require restoration of user data.
	probeDir, err := os.MkdirTemp(u.stateDir, "validation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(probeDir)
	pref, err := probePreferences(probeDir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	runtimeState := filepath.Join(probeDir, "runtime.json")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var command *exec.Cmd
	flatLegacy := strings.HasPrefix(expected.Version, "v1.") && !isFirstHopBuild(expected) &&
		(!origin || adoptionPathMissing(filepath.Join(root, platformFile("sce-origin"))))
	if flatLegacy {
		// Flat legacy launchers resolve build metadata against their working
		// directory. Supply the verified identity in the isolated workspace.
		if err := writeJSONAtomic(filepath.Join(probeDir, "BUILD-INFO.json"), expected, 0o600); err != nil {
			return err
		}
		command = exec.CommandContext(ctx, filepath.Join(root, "start.sh"))
	} else {
		command, err = programCommand(ctx, root, origin, "-f", pref)
		if err != nil {
			return err
		}
		if origin {
			isolateOriginProbe(command, probeDir)
		}
	}
	command.Dir = probeDir
	command.Env = append(os.Environ(),
		"SUBCONVERTER_PORTABLE_DATA_ROOT="+probeDir,
		"SUBCONVERTER_PORTABLE_PROGRAM_ROOT="+root,
		"SUBCONVERTER_SKIP_AUTO_UPDATE=1",
		"SUBCONVERTER_STATISTICS_ENABLED=false",
		"PREF_PATH="+pref,
		"PORT="+strconv.Itoa(port),
		"SUBCONVERTER_LISTEN_ADDRESS=127.0.0.1",
		"SUBCONVERTER_LISTEN_PORT="+strconv.Itoa(port),
		"SUBCONVERTER_RUNTIME_STATE_FILE="+runtimeState,
		"SUBCONVERTER_UPDATE_VALIDATION=1",
	)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return err
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 3 * time.Second}
	ready := false
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case processErr := <-waited:
			return fmt.Errorf("portable runtime exited before readiness: %v; stdout=%s; stderr=%s", processErr, truncateOutput(stdout.String()), truncateOutput(stderr.String()))
		default:
		}
		response, requestErr := client.Get(baseURL + "/healthz")
		if requestErr == nil {
			body, _ := io.ReadAll(io.LimitReader(response.Body, 32))
			response.Body.Close()
			if response.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok" {
				ready = true
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		_ = terminateProcess(command.Process)
		<-waited
		return fmt.Errorf("portable runtime did not become healthy; stdout=%s; stderr=%s", truncateOutput(stdout.String()), truncateOutput(stderr.String()))
	}

	versionRequest, _ := http.NewRequest(http.MethodGet, baseURL+"/version", nil)
	versionRequest.Header.Set("Origin", "http://127.0.0.1")
	versionResponse, err := client.Do(versionRequest)
	if err != nil {
		_ = terminateProcess(command.Process)
		<-waited
		return err
	}
	versionBody, _ := io.ReadAll(io.LimitReader(versionResponse.Body, 512))
	versionResponse.Body.Close()
	version := strings.TrimSpace(string(versionBody))
	expectedPrefix := "SubConverter-Extended " + expected.Version
	if versionResponse.StatusCode != http.StatusOK || (version != expectedPrefix+" backend" && version != expectedPrefix+"-"+expected.Revision[:7]+" backend") {
		_ = terminateProcess(command.Process)
		<-waited
		return fmt.Errorf("portable runtime version mismatch: %q", strings.TrimSpace(string(versionBody)))
	}

	{
		parameters := url.Values{}
		parameters.Set("target", "clash")
		parameters.Set("url", "ss://YWVzLTEyOC1nY206cGFzc3dvcmQ@example.com:8388#Smoke")
		parameters.Set("insert", "false")
		parameters.Set("emoji", "false")
		parameters.Set("list", "true")
		conversionResponse, err := client.Get(baseURL + "/sub?" + parameters.Encode())
		if err != nil {
			_ = terminateProcess(command.Process)
			<-waited
			return err
		}
		conversionBody, _ := io.ReadAll(io.LimitReader(conversionResponse.Body, 1<<20))
		conversionResponse.Body.Close()
		if conversionResponse.StatusCode != http.StatusOK || !bytes.Contains(conversionBody, []byte("name: Smoke")) || !bytes.Contains(conversionBody, []byte("server: example.com")) {
			_ = terminateProcess(command.Process)
			<-waited
			return errors.New("portable runtime conversion validation failed")
		}
	}

	if err := terminateProcess(command.Process); err != nil {
		return err
	}
	select {
	case processErr := <-waited:
		if processErr != nil && requiresCleanRuntimeShutdown() {
			return fmt.Errorf("portable runtime did not stop cleanly: %w", processErr)
		}
	case <-time.After(20 * time.Second):
		_ = command.Process.Kill()
		<-waited
		return errors.New("portable runtime did not stop after SIGTERM")
	}
	if _, err := os.Stat(runtimeState); !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(runtimeState)
		if requiresCleanRuntimeShutdown() {
			return errors.New("portable runtime state was not removed after shutdown")
		}
	}
	return nil
}

func truncateOutput(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	if len(value) > 1600 {
		return value[len(value)-1600:]
	}
	return value
}
