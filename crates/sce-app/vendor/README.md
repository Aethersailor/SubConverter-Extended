# HTTP dependencies

The HTTP/1 parser and the URI type both enforce a 16-bit request-target
limit upstream. The service accepts subscription links within the original
800 KiB request head. Keeping the changes in the parser and URI type lets
Hyper continue to own request framing, buffering, and connection reuse.

The HTTP/1 server builder also has an opt-in `small_initial_buffers`
setting. Dedicated servers start each connection with 1 KiB read and
header buffers. Growth and the configured request limit are unchanged.
The default builder retains Hyper's 8 KiB initial sizes.

These sources come from the following crates.io archives. The hashes are
the registry checksums recorded before switching to local Cargo patches.

| Package | Archive SHA-256 | Upstream revision |
| --- | --- | --- |
| http 1.6.0 | `a07dc2d082802d1782faa5b3c8ac252f3a4fc89f51e76c3f37dc2d1a5b857c05` | [91b02a1](https://github.com/hyperium/http/tree/91b02a18413b9fe27eab7c1978953abb6445be7d) |
| hyper 1.13.1 | `0b4103e2402359816f712c8d94e2258d6a1af36030e67bdec27448b22526eb0c` | [16ac4b5](https://github.com/hyperium/hyper/tree/16ac4b5f42b0933d95ae9782c635d5d4c7173afc) |

Each directory retains the published manifest, README, licenses, and library
sources. Standalone test files and their module and target declarations are
omitted. The workspace excludes these libraries from its member list.

When updating either crate, check upstream security and compatibility changes
and refresh the relevant local copy and checksum. Check the URI offsets as
well as the HTTP/1 parser limit. If upstream supports this request size,
remove the corresponding patch and regenerate the lockfile.
