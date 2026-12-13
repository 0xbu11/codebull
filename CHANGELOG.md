# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: see "Versioning policy" below.

## [Unreleased] - proposed 0.1.0 (DRAFT, version number not decided)

### Added
- `/health` reports `copy_budget` (used / limit / remaining) so users can see the per-process instrumentation ceiling.
- Duration instrumentation between two tracepoints (`pkg/duration`).
- Per-tracepoint rate limiting (`pkg/ratelimit`).
- Variable-level filtering (`variable` query parameter), stack trace collection, `/variable/information`
  with recursive struct fields, global variable capture over WebSocket, `/trace/list` and `/trace/all`.
- Function-name matching for generic and versioned names.
- Go 1.26 support (in addition to 1.22).
- Repository: `NOTICE`, `CHANGELOG.md`.

### Fixed
- GC crash `fatal error: found pointer to free object` with duration (and other trampoline) tracepoints placed on the first instruction after a call: the patcher gave the trampoline the previous pcdata range's StackMapIndex / spdelta, so GC ran with a pointer map that omitted live slots while a goroutine sat in `trap.Handler`.
- Interface values holding numbers and bools are rendered from the interface data word.
- Implausible slice headers are refused instead of read.
- Go 1.26 register (R11) / pcdata / GC tail metadata handling in the patcher.
- `go.sum` pinned `golang.org/x/arch v0.23.0` while `go.mod` requires `v0.8.0` (builds with `GOWORK=off` failed).
- Exported `Makefile` pointed at a non-existent `demo/demo.go`.
- README: build flags (`-gcflags="all=-dwarflocationlists=true -N -l"`), LLVM 18 requirement, platform support.
- Stale `pkg/ratelimit` test that did not compile. `pkg/server` WebSocket tests now set a read deadline, so a failing test fails fast instead of hanging until the package timeout (this does not fix `TestHandleWebSocket_Disabled`, which still fails because the protocol changed; it is a known issue).
- Data race between registering and running the global-variable monitor worker (`stopCh` is now passed to the worker).
- `DELETE /trace/all` no longer clears global monitors when removing trace points failed, and logs response-encoding errors.
- Global monitor keys no longer collide for variable names containing spaces.
- Fixed-window rate limiter no longer loses concurrent increments when a window rolls over.

### Changed
- `register_global_monitor` now returns an error response when `point.variable_names` is empty or `point.line` (interval in ms) is <= 0, instead of silently accepting it (previously documented as Required).
- Repository hygiene: ~190 MB of committed binaries and dumps are no longer tracked in the development repository.

### Known limitations
Linux amd64 only; `-race` builds of the instrumented program are not supported; arm64 is not part of this release.

## Versioning policy (proposed)
- Semantic Versioning, still `0.y.z`: the Go API is just the blank import (`_ ".../codebull"`), the stable surface is the
  HTTP/WebSocket contract in `API.md`. Breaking contract changes bump `y`; fixes bump `z`.
- Packages under `pkg/` are internal implementation details and carry no stability promise.
- Supported Go: 1.22.x and 1.26.x. Dropping one is a minor bump.

## Release notes (DRAFT)
CodeBull <version> is the first release prepared with a changelog. Highlights: duration measurement between tracepoints,
rate limiting, variable filtering and global-variable capture, Go 1.26 support, and a visible instrumentation budget in
`/health`. Requires Linux amd64, Go 1.22.x/1.26.x and LLVM 18 development files. arm64 is not supported yet.
