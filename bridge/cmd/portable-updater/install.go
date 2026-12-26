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
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxMutableFileSize int64 = 32 << 20
)

var errSwapIncomplete = errors.New("portable root exchange requires recovery; pending data was retained")

var portablePreferenceNames = [...]string{"pref.toml", "pref.yml", "pref.ini"}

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

	current, err := u.currentBuildInfo(u.root)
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

	candidate, err := u.currentBuildInfo(candidateRoot)
	if err != nil {
		return 1, fmt.Errorf("read candidate portable identity: %w", err)
	}
	if candidate.Version != metadata.Version || candidate.Revision != metadata.Revision || candidate.BuildDate != metadata.BuildDate {
		return 1, errors.New("candidate BUILD-INFO.json does not match the selected stable Release manifest")
	}
	if err := u.preservePortableData(u.root, current, candidateRoot, candidate, nil); err != nil {
		return 1, fmt.Errorf("preserve portable user data: %w", err)
	}
	if err := u.validateRuntime(candidateRoot, candidate, true); err != nil {
		return 1, fmt.Errorf("candidate runtime validation failed before installation: %w", err)
	}

	pending := pendingTransaction{
		Schema:        stateSchema,
		Phase:         "prepared",
		Root:          u.root,
		CandidateRoot: candidateRoot,
		Old:           current,
		New:           candidate,
		StartedAt:     time.Now().Unix(),
	}
	if err := writeJSONAtomic(u.pending, pending, 0o600); err != nil {
		return 1, err
	}
	u.logf("installing %s over %s from %s", candidate.Version, current.Version, downloadSource)

	if err := atomicSwapDirectories(u.root, candidateRoot); err != nil {
		if !errors.Is(err, errSwapIncomplete) {
			_ = os.Remove(u.pending)
		}
		return 1, fmt.Errorf("atomically exchange portable roots: %w", err)
	}
	pending.Phase = "exchanged"
	if err := writeJSONAtomic(u.pending, pending, 0o600); err != nil {
		if rollbackErr := atomicSwapDirectories(u.root, candidateRoot); rollbackErr != nil {
			return 1, fmt.Errorf("persist exchanged transaction: %v; emergency rollback also failed: %w", err, rollbackErr)
		}
		return 1, err
	}
	if err := u.validatePreparedRoot(pending); err != nil {
		rollbackErr := atomicSwapDirectories(u.root, candidateRoot)
		if rollbackErr != nil {
			return 1, fmt.Errorf("post-install validation failed: %v; rollback failed: %w", err, rollbackErr)
		}
		_ = os.Remove(u.pending)
		state := u.baseState()
		state.OK = false
		state.State = "rolled_back"
		state.Error = err.Error()
		state.Message = "Candidate validation failed; the previous portable root was restored."
		_ = u.writeState(state)
		return 1, fmt.Errorf("post-install validation failed and was rolled back: %w", err)
	}

	if err := u.finalizeAppliedRoot(candidateRoot); err != nil {
		return 1, err
	}
	if err := u.clearPending(); err != nil {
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
	if err := os.RemoveAll(rollbackRoot); err != nil {
		return fmt.Errorf("remove previous rollback root: %w", err)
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
	rollbackRoot := u.rollbackRoot()
	current, err := u.currentBuildInfo(u.root)
	if err != nil {
		return 1, err
	}
	rollbackInfo, err := u.currentBuildInfo(rollbackRoot)
	if err != nil {
		return 1, errors.New("no validated rollback root is available")
	}
	for _, dir := range []string{filepath.Dir(rollbackRoot), rollbackRoot, filepath.Join(rollbackRoot, "base")} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return 1, fmt.Errorf("rollback requires a real directory: %s", dir)
		}
	}
	if err := u.preservePortableData(u.root, current, rollbackRoot, rollbackInfo, u.rollbackResourceBackup()); err != nil {
		return 1, err
	}
	if err := u.validateRuntime(rollbackRoot, rollbackInfo, true); err != nil {
		return 1, fmt.Errorf("rollback root validation failed before exchange: %w", err)
	}
	pending := pendingTransaction{
		Schema:        stateSchema,
		Phase:         "rollback-prepared",
		Root:          u.root,
		CandidateRoot: rollbackRoot,
		Old:           current,
		New:           rollbackInfo,
		StartedAt:     time.Now().Unix(),
	}
	if err := writeJSONAtomic(u.pending, pending, 0o600); err != nil {
		return 1, err
	}
	if err := atomicSwapDirectories(u.root, rollbackRoot); err != nil {
		if !errors.Is(err, errSwapIncomplete) {
			_ = os.Remove(u.pending)
		}
		return 1, err
	}
	pending.Phase = "rollback-exchanged"
	_ = writeJSONAtomic(u.pending, pending, 0o600)
	if err := u.validatePreparedRoot(pending); err != nil {
		restoreErr := atomicSwapDirectories(u.root, rollbackRoot)
		if restoreErr != nil {
			return 1, fmt.Errorf("rollback validation failed: %v; restoring the newer root also failed: %w", err, restoreErr)
		}
		_ = os.Remove(u.pending)
		return 1, fmt.Errorf("rollback validation failed and the newer root was restored: %w", err)
	}
	if err := u.clearPending(); err != nil {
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

// Only normal installs and rollbacks have just finished copying all user data.
// Link this exact transaction for the lifetime of the validation probe. Older
// candidates ignore the link. If unavailable, the legacy migration still runs.
func (u *updater) validatePreparedRoot(tx pendingTransaction) error {
	if strings.HasPrefix(tx.Old.Version, "v1.") {
		marker := preparedMigrationPath(u.stateDir, os.Getpid())
		if err := os.Link(u.pending, marker); err == nil {
			defer os.Remove(marker)
		}
	}
	return u.validateRuntime(u.root, tx.New, false)
}

func preparedMigrationPath(state string, pid int) string {
	return filepath.Join(state, fmt.Sprintf("validation-prepared-%d.json", pid))
}

func preparedMigration(state string, pid int) bool {
	marker, err := os.Lstat(preparedMigrationPath(state, pid))
	if err != nil || !marker.Mode().IsRegular() {
		return false
	}
	pending, err := os.Lstat(filepath.Join(state, "pending.json"))
	return err == nil && os.SameFile(marker, pending)
}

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
	rootInfo, rootErr := u.currentBuildInfo(u.root)
	candidateInfo, candidateErr := u.currentBuildInfo(pending.CandidateRoot)

	rootIsNew := rootErr == nil && rootInfo == pending.New
	rootIsOld := rootErr == nil && rootInfo == pending.Old
	candidateIsNew := candidateErr == nil && candidateInfo == pending.New
	candidateIsOld := candidateErr == nil && candidateInfo == pending.Old

	if rootIsOld && candidateIsNew {
		// A previous attempt may have been interrupted before the exchange.
		// Honor subsequent edits to the still-active installation on retry.
		for _, path := range []string{u.root, pending.CandidateRoot} {
			if info, err := os.Lstat(path); err != nil || !info.IsDir() {
				return 1, errors.New("invalid portable directory during recovery")
			}
		}
		if err := u.preservePortableData(u.root, pending.Old, pending.CandidateRoot, pending.New, u.rollbackResourceBackup()); err != nil {
			return 1, fmt.Errorf("preserve portable data during recovery: %w", err)
		}
		if err := u.validateRuntime(pending.CandidateRoot, pending.New, true); err != nil {
			return 1, fmt.Errorf("pending candidate no longer validates: %w", err)
		}
		if err := atomicSwapDirectories(u.root, pending.CandidateRoot); err != nil {
			return 1, err
		}
		rootIsNew = true
		candidateIsOld = true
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
	if err := u.validateRuntime(u.root, pending.New, false); err != nil {
		if rollbackErr := atomicSwapDirectories(u.root, oldRoot); rollbackErr != nil {
			return 1, fmt.Errorf("recovered root validation failed: %v; rollback also failed: %w", err, rollbackErr)
		}
		_ = os.Remove(u.pending)
		return 1, fmt.Errorf("pending update validation failed and was rolled back: %w", err)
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

func (u *updater) validateRuntime(root string, expected buildInfo, checkConversion bool) error {
	pref := os.Getenv("PREF_PATH")
	// v1.16.1 ignores SUBCONVERTER_UPDATE_VALIDATION. Validate the user's
	// preferences with its own parser, but only start HTTP with the isolated
	// probe configuration. This also covers recovery after an exchange.
	if !checkConversion && isFirstHopBuild(expected) {
		if err := validateFirstHopPreferences(root, pref); err != nil {
			return err
		}
		checkConversion = true
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	runtimeState := filepath.Join(u.stateDir, fmt.Sprintf("validation-runtime-%d.json", os.Getpid()))
	_ = os.Remove(runtimeState)

	if checkConversion {
		probeDir, err := os.MkdirTemp(u.stateDir, "validation-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(probeDir)
		pref = filepath.Join(probeDir, "pref.ini")
		if err := os.WriteFile(pref, []byte("[common]\ndefault_external_config=local.ini\n[advanced]\nenable_cache=false\n"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(probeDir, "local.ini"), []byte("[custom]\nenable_rule_generator=false\n"), 0o600); err != nil {
			return err
		}
	}
	command, err := validationCommand(root, pref)
	if err != nil {
		return err
	}
	command.Env = append(os.Environ(),
		"PREF_PATH="+pref,
		"PORT="+strconv.Itoa(port),
		"SUBCONVERTER_LISTEN_ADDRESS=127.0.0.1",
		"SUBCONVERTER_LISTEN_PORT="+strconv.Itoa(port),
		"SUBCONVERTER_RUNTIME_STATE_FILE="+runtimeState,
		"SUBCONVERTER_UPDATE_VALIDATION=1",
	)
	if isFirstHopBuild(expected) {
		command.Env = append(command.Env, "SUBCONVERTER_STATISTICS_ENABLED=false")
	}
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

	if checkConversion {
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
