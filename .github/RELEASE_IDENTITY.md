# Formal release identity contract

A formal release has exactly one identity:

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

## State machine

1. Dispatch `Prepare Formal Release` with `confirm_release` checked. Select
   `dev` for the v1 line or `v2` for the v2 line. Select `v2` explicitly even
   if the default branch still displays the older form. Entering a v2 version
   in the old `dev` workflow would tag the wrong code. The selected workflow
   uses the commit recorded by the dispatch. Supply an unused version for
   that major or leave it empty to increment the latest patch of that major.
   The first automatic v2 version is `v2.0.0`.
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

The development channels are independent, but there is one `master`, one
public release stream and one `latest` per registry. After promoting v2,
keep v1 maintenance on `dev`. Publishing a v1 maintenance release through
the former workflow could promote an unintended revision. Rolling back an
image tag does not undo a published Release or restore upgraded clients.
