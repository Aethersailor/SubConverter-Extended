# Mihomo Parser Bridge

`bridge/` provides the CGO wrapper that lets SubConverter-Extended reuse
Mihomo's native subscription parser.

## Current status

The bridge is integrated into the C++ build:

- `bridge/converter.go` exports `ConvertSubscription` and `FreeString`.
- `bridge/parser.go` parses native YAML and URI/base64 subscriptions with
  per-proxy validation. Native YAML is validated strictly; URI subscriptions
  skip invalid nodes and fail only when no valid nodes remain.
- `src/parser/mihomo_bridge.cpp` calls the exported Go functions and converts
  Mihomo JSON output into C++ proxy nodes.
- `DecodeMrsRuleset` uses Mihomo's domain trie and CIDR set readers for inline
  expansion of `clash-domain` and `clash-ipcidr` MRS sources. Native rule
  providers retain the original MRS URL for the client.
- `src/generator/config/nodemanip.cpp` selects the parser after the request
  target has been resolved. `clash` and `clashr` use the Mihomo bridge and fail
  closed on parser errors; every other target uses the legacy node parser.
  Consequently, `target=auto` uses Mihomo for node parsing only when its
  User-Agent resolves to `clash` or `clashr`.
- `CMakeLists.txt` enables `USE_MIHOMO_PARSER` automatically when either
  `bridge/libmihomo.so` or `bridge/libmihomo.a` is present.

## Build modes

### Alpine Docker image

The default `Dockerfile` builds `libmihomo.so` with `go build
-buildmode=c-shared`.

This is the preferred Alpine path because the Go runtime boundary stays inside
the shared object, avoiding the musl initialization crash seen with static
`c-archive` linking.

### Debian Docker image

`docker/Dockerfile.debian` builds `libmihomo.a` with `go build
-buildmode=c-archive`.

This path is kept for glibc-based binary builds where static archive linking is
stable and easier to package.

## Local development

Install Go and a working C compiler for the target platform before building the
CGO archive. If your IDE reports that `libmihomo.h` is missing, build the
bridge locally:

```bash
cd bridge
bash build.sh
```

`build.sh` first regenerates the capability manifest and all derived parser
metadata, then builds the static `c-archive`. The generated artifacts are:

- `bridge/libmihomo.h`
- `bridge/libmihomo.a`
- `bridge/mihomo_capabilities.json`
- `bridge/proxy_validation_generated.go`
- `src/parser/mihomo_schemes.h`
- `src/parser/param_compat.h`

The Alpine Docker build follows the same generation sequence but produces
`bridge/libmihomo.so`. Review changes to generated, checked-in metadata before
committing them.

`mihomo_capabilities.json` is the single generated description of the pinned
Mihomo module. The validation source and both C++ headers are derived from that
manifest. Generation stops if the manifest is missing or incompatible; the
build does not fall back to a hard-coded protocol or parameter list.

## Updating Mihomo

The current checked-in Go module pins the Mihomo module version in `go.mod`.
When intentionally updating Mihomo, update and verify the bridge from
`bridge/`:

```bash
go get github.com/metacubex/mihomo@<version-or-ref>
go mod tidy
```

Then run `bash build.sh` to rebuild the static library. To regenerate only the
validation source, capability manifest, and parser headers, run the following
from `bridge/` before rebuilding the Docker image.

```bash
bash ../scripts/ci/generate-bridge.sh
```

The script reads the pinned Mihomo source and writes the capability manifest
before generating both headers from that manifest. Run it with `--outputs`
to list the generated paths relative to the repository root.

## License

The Mihomo parser dependency comes from
[metacubex/mihomo](https://github.com/metacubex/mihomo). Its `Meta` kernel
branch and the release version pinned by this bridge are licensed under
[GPL-3.0](https://github.com/MetaCubeX/mihomo/blob/Meta/LICENSE).

SubConverter-Extended is also licensed under GPL-3.0, and the combined project
remains GPL-3.0 licensed.
