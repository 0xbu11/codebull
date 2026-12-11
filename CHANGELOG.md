# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: see "Versioning policy" below.

## [Unreleased] - proposed 0.1.0 (DRAFT, version number not decided)

### Added
- `/health` reports `copy_budget` (used / limit / remaining) so users can see the per-process instrumentation ceiling.
- Duration instrumentation between two tracepoints (`pkg/duration`), with design notes in `design/LATENCY_DESIGN.md`.
- Per-tracepoint rate limiting (`pkg/ratelimit`, `API_RATELIMIT.md`, `design/RATELIMIT_DESIGN.md`).
- Variable-level filtering (`variable` query parameter), stack trace collection, `/variable/information`
  with recursive struct fields, global variable capture over WebSocket, `/trace/list` and `/trace/all`.
- Function-name matching for generic and versioned names.
- Go 1.26 support (in addition to 1.22).
- Repository: `ARCHITECTURE.md`, `CONTRIBUTING.md`, `NOTICE`, `CHANGELOG.md`, `RELEASE_CHECKLIST.md`.

### Fixed
- Interface values holding numbers and bools are rendered from the interface data word.
- Implausible slice headers are refused instead of read.
- Go 1.26 register (R11) / pcdata / GC tail metadata handling in the patcher.
- `go.sum` pinned `golang.org/x/arch v0.23.0` while `go.mod` requires `v0.8.0` (builds with `GOWORK=off` failed).
- Exported `Makefile` pointed at a non-existent `demo/demo.go`.
- README: build flags (`-gcflags="all=-dwarflocationlists=true -N -l"`), LLVM 18 requirement, platform support.
- Stale `pkg/ratelimit` test that did not compile; `TestHandleWebSocket_Disabled` can no longer hang for the package timeout.

### Changed
- Repository hygiene: ~190 MB of committed binaries and dumps are no longer tracked (`ego-shadow`).

### Known limitations
See "Known issues" in `RELEASE_CHECKLIST.md`. Linux amd64 only; arm64 is not part of this release.

## Versioning policy (proposed)
- Semantic Versioning, still `0.y.z`: the Go API is just the blank import (`_ ".../codebull"`), the stable surface is the
  HTTP/WebSocket contract in `API.md`. Breaking contract changes bump `y`; fixes bump `z`.
- Packages under `pkg/` are internal implementation details and carry no stability promise.
- Supported Go: 1.22.x and 1.26.x. Dropping one is a minor bump.

## Release notes (DRAFT)
CodeBull <version> is the first release prepared with a changelog. Highlights: duration measurement between tracepoints,
rate limiting, variable filtering and global-variable capture, Go 1.26 support, and a visible instrumentation budget in
`/health`. Requires Linux amd64, Go 1.22.x/1.26.x and LLVM 18 development files. arm64 is not supported yet.
