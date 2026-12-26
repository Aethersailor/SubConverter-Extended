# Formal release identity contract

A formal release has one identity.

`vX.Y.Z tag -> tag commit -> source tree -> packages -> SHA256SUMS -> RELEASE-MANIFEST.json -> Docker Hub/GHCR version manifests -> OCI revision`

The canonical revision is the full 40-character tag commit SHA. The compiled
`BUILD_ID` and runtime `/version` suffix use its seven-character prefix. A
historical version is never rebuilt, retagged, re-uploaded, or regenerated.
A correction requires a new version.

## Package rehearsal

To build the full matrix without publishing, manually run `Build and Push
Docker image` on the target development branch with `package_version` set to
the planned version. For example, to exercise the v2 workflow from the CLI,
use this command.

```sh
gh workflow run build-dockerhub.yml --repo Aethersailor/SubConverter-Extended \
  --ref v2 -f package_version=v2.0.0
```

Check the selected ref and run title (`Package v2.0.0 from v2 without
publishing`). A normal development build with an empty `package_version`
publishes its development image. Older copies of the workflow may lack this
input. Always select the branch containing the package workflow.

Package mode uses the branch commit, its locked dependencies, the release
Linux matrix, and the regular Windows and OpenWrt builders. Actions retains
the three Linux packages, one Windows package, 17 APK and 17 IPK packages,
image archives and dependency snapshot for one day. This run cannot refresh
dependencies, write back files, publish images, advance branches or tags,
create a Release, or notify the feed. These artifacts are for verification
only. Compare their embedded revision with the dispatch SHA. The formal
build uses the resulting `master` commit after the merge.

## Handing the stable channel to v2

**Maintainers.** Before dispatch, record the approved `v2` SHA, current
`master` SHA, public release tag and both registries' `latest` digests.
The release workflow on the **selected ref** determines what gets tagged.
Check that ref even when the run form opens on the default branch.

| Operation | Workflow and ref | Public effect |
|---|---|---|
| Keep developing either line | Push to `dev` or `v2` | Updates only its development image channel |
| Rehearse v2 artifacts | `Build and Push Docker image` on `v2`, with `package_version` | Temporary Actions artifacts |
| First v2 stable release and later v2 fixes | `Prepare Formal Release` on `v2` | Advances `master`, creates the tag and starts formal publication |
| Maintain v1 after the handoff | Keep fixes on `dev` | No stable release through the shared channel |

For the first v2 release, retire the former `dev` dispatch from the release
procedure, including any saved automation. The old workflow reads the tip
of `dev` and accepts a v2 version string. If `master` already contains that
tip, it can tag the existing v1 commit as v2. After the handoff, leaving
the old version field blank can also increment a v2 tag while selecting
`dev`. A successful tag identity check alone cannot distinguish these cases.

Compare the approved SHA with the remote branch and inspect any changes
unique to `master` **before** dispatch. These read-only commands use the
repository checkout and an up-to-date local view of the remote branches.

```sh
git ls-remote origin refs/heads/dev refs/heads/v2 refs/heads/master
git log --oneline origin/v2..origin/master
git diff --stat origin/v2...origin/master
```

Once the tag exists, publication is automatic. Trace the dispatch SHA to
the resulting **tag commit** and use the latter for package and OCI checks.
GitHub Release visibility precedes registry promotion, and the OpenWrt
feed notification follows a successful formal workflow. A local service
cutover does not control these consumers.

## State machine

1. To release v2, dispatch `Prepare Formal Release` with `confirm_release`
   checked. Select `v2` explicitly even if the default branch displays the
   older form. The workflow on `v2` uses the commit recorded by the dispatch.
   Supply an unused v2 version or leave it empty to increment the latest
   v2 patch. The first automatic v2 version is `v2.0.0`.
2. The workflow merges the selected revision into `master` and removes the repository README
   and its illustrations from the release tree. It pushes `master` together
   with one annotated version tag in a single atomic operation.
3. The tag push starts `Formal Release`. Before building, the workflow checks
   that the event SHA, checkout SHA, and peeled tag SHA are identical and that
   the tag commit is on the first-parent history of `master`. It also checks
   that the GitHub Release and both registry version tags are absent. It records
   each registry's current `latest` digest for promotion and recovery.
4. Run-scoped candidate images and all packages are built from the same tag
   checkout. Package `BUILD-INFO.json`, OCI labels, asset checksums, and registry
   manifests identify that revision. The workflow builds the multi-platform
   index from the verified image digests in both registries and checks both
   destinations before writing a version tag.
5. The workflow creates a draft associated with the run, uploads its assets,
   and records the release ID and manifest checksum. It downloads the assets
   again and verifies them against that checksum, the source revision and the
   registry digests.
6. The workflow publishes the GitHub Release and advances `latest` in each
   registry to the verified version digest. If either promotion fails or a
   digest differs, it attempts to restore both previous `latest` digests.

The workflow enforces source identity and rejects existing release names and
registry version tags. GitHub release immutability, Docker Hub tag immutability,
and release attestations are separate from these workflow checks.

## Existing v1.3.0

`v1.3.0` retains its original packages and legacy seven-character OCI revision.
Corrections use a new version.

## Recovery

Before tag creation, make corrections on the selected branch. After an interrupted publication,
use **Re-run failed jobs** on the original Actions run while its one-day build
artifacts are available. This reuses the successful build outputs. The publish
job accepts an existing version tag only when its index digest matches those
artifacts. The draft uploader verifies each existing asset and fills missing
ones in the same run's draft. If the Release is already public, finalization
verifies its recorded ID and manifest again and completes the missing `latest`
promotion. A changed version digest, a different draft, or an independently
advanced `latest` requires investigation.

The development channels share one `master`, one public release stream and
one `latest` per registry. Restoring a registry pointer cannot withdraw a
public Release or restore clients that already upgraded. For a bad public
build, retain its identity, notify affected operators and issue a corrected
version from the active release branch.

## Operator cutover and rollback

Keep the existing hostname, `/sub` URLs, aliases, credentials, template
paths, managed update prefix and monitoring endpoints. Users need no URL
rewrite or template conversion. A rollback to v1 removes the new v2 APIs,
so keep clients on the legacy entry points during the rollback window.

1. Record the current image digest or portable package identity, environment,
   port bindings and actual mounts. Save edits made in the container's writable
   layer. Back up preferences, templates, rules, profiles, scripts, static
   files, updater state and statistics. Resolve relative paths from the active
   preference directory, including a custom `PREF_PATH`.
2. Rehearse on a private listener with a copy of the data and separate
   writable paths. Keep scheduled tasks and uploads inactive on this copy.
   Compare `/healthz`, the revision, a representative old `/sub` request and
   its `HEAD` response. Compare provider ordering, rule targets and managed
   refresh URLs. Check authentication, aliases, static redirects and
   `/dashboard/data` where enabled. Use synthetic sources and keep credentials
   out of logs. Set `BASE_URL` to the direct listener first, then the
   proxied URL, using the same authentication as existing monitors.

   ```sh
   curl -fsS "$BASE_URL/healthz"
   curl -fsS -H 'Origin: https://example.org' "$BASE_URL/version"
   ```

   Expect `ok` and the intended release version with its build ID. The
   `Origin` header requests the plain-text probe. Verify the full revision
   against the running image ID and OCI label or the selected portable
   runtime’s `BUILD-INFO.json`. The installation root identifies the original package.

3. A single Compose listener on port 25500 needs a restart window. For a
   proxy-based handoff, route new requests to the healthy replacement and
   let the previous backend finish in-flight requests. Repeat the probes
   through the public hostname. Keep each statistics directory under one
   writer. For continuous history, drain and stop the old writer before
   transferring the final state and starting its successor. Account for
   that window separately from connection draining.
4. Watch response errors, timeouts, tail latency, restarts, memory pressure,
   startup counts and subscription counters. If a required legacy request
   changes or health deteriorates, direct new traffic back to a verified v1
   backend, drain the candidate and restore the pinned version. Quiesce
   writers before switching state, preserve any new data and recheck the
   old endpoint and counters. Do not blindly overwrite live data with the
   pre-upgrade backup.

For portable upgrades, follow the
[Linux](../scripts/templates/portable-update-readme.txt) or
[Windows](../scripts/templates/portable-update-readme-windows.txt) instructions
for the installed updater, including how to disable automatic installation
before rollback. Keep the installation and its sibling `.update` directory
together. Version selection lives in `active.json`. A rollback switches
the runtime and leaves all current user changes and statistics in place.

After a manual upgrade using v1.16.1's updater, run the installed update
command with `status` before editing the new installation. The first command
finishes restoring the original data directory. If v1 cannot copy a managed
file over 32 MiB, use the verified new updater from a separate directory
with `apply --root <installation>` once the new stable release is available.

On OpenWrt, retain the matching package type and architecture,
UCI configuration, persistent resources and the previous installer. Check the
installation result, service state and actual LuCI and subscription behavior.
IPK updates are manual. A failed APK hook can leave new files installed.
