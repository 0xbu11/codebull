# CodeBull Setup

CodeBull is a dynamic instrumentation library for Go applications.

## Requirements

**Important:** This project only supports Go versions **1.22.x** and **1.26.x**. Other Go versions are not supported.

Ensure you have Go 1.22.x or Go 1.26.x installed.

## Quick Start

### 1. Installation

Ensure you have Go 1.22.x or Go 1.26.x installed and a C/C++ toolchain for cgo
(`sudo apt install g++` on Debian/Ubuntu). **You do not need to install LLVM**: the
prebuilt native library (`pkg/codebull/libcodebull_impl.a`, ~66 MB) already contains
the LLVM 18, zlib, zstd and ncurses/tinfo code it needs, so neither building nor
running your instrumented app depends on `libLLVM`. The final binary needs
**glibc >= 2.38** (Ubuntu 24.04 ships 2.39, which meets the floor; Debian 12 / `golang:1.22`
images ship 2.36 and fail to link) and the system `libstdc++.so.6`
(GLIBCXX_3.4.29 or newer, i.e. GCC 11+).

```bash
# Clone the repository (if not already done)
git clone git@github.com:0xbu11/codebull.git
cd codebull
```

### 2. Integration

To instrument your application, import the codebull package (using a blank import if you only need the side effects) and ensure your code is compiled with specific flags to preserve debug information.

**In your `main.go`:**

```go
import (
    _ "github.com/0xbu11/codebull" // Triggers auto-start (default port 8888)
)

func main() {
    // ... your application logic ...
}
```

### 3. Compilation

You **must** compile your application with DWARF location lists and without
optimisation/inlining, otherwise variables cannot be resolved at tracepoints:

```bash
go build -gcflags="all=-dwarflocationlists=true -N -l" \
    -ldflags="-compressdwarf=false" -o myapp .
```

### 4. Running

Run your application. The Shadow server will automatically start on port **8888** by default.

To change the port for both HTTP and WebSocket, set one of these environment variables before starting your app:

- `EGO_SHADOW_PORT` (port only, e.g. `9000`)
- `EGO_SHADOW_ADDR` (full listen address, e.g. `127.0.0.1:9000` or `:9000`)

`EGO_SHADOW_ADDR` has higher priority than `EGO_SHADOW_PORT`.

```bash
export EGO_SHADOW_PORT=9000
./myapp
```

You can verify it's running:
```bash
curl http://localhost:9000/health
```

### 5. Use with the VS Code Extension

For the best workflow, use this project together with the VS Code extension:

- [CodeBull on VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=0xbu11.codebull)

Install the extension, open your Go project in VS Code, and start your instrumented application first. The extension can then connect to the running Shadow server and let you add log, metric, and flamegraph tracepoints directly from the editor.

If you are using the default server settings, connect the extension to `127.0.0.1:8888`. If you changed the server address with `EGO_SHADOW_PORT` or `EGO_SHADOW_ADDR`, use the same address in the extension.

### 6. Running the Demo

A demo application is included to showcase the functionality.

```bash
# Build with DWARF preserved (required for variable harvesting)
go build \
    -gcflags="all=-dwarflocationlists=true -N -l" \
    -ldflags="-w=0 -s=0 -compressdwarf=false" \
    -o demo_bin ./demo/simple_demo.go

./demo_bin
```

## Supported platforms and limitations

| Item | Status |
|---|---|
| Go | 1.22.x and 1.26.x only |
| OS / CPU | **Linux amd64 only**. arm64 is in development and is not supported yet. |
| Native dependency | g++ (cgo) and the system libstdc++. LLVM is bundled statically in the prebuilt library; no LLVM install is needed. |
| glibc | >= 2.38 (highest symbol version used: `GLIBC_2.38`). Ubuntu 24.04 (ships 2.39, which meets the floor); Debian 12 and `golang:1.22` images (2.36) cannot link. |
| Download size | `libcodebull_impl.a` is ~66 MB (each module version adds about that much to `go get` / clone size). |
| Build flags | The instrumented app must be built with DWARF location lists and without optimisation (see step 3). |
| Instrumentation budget | At most 20 function copies per process (`copy_budget` in `/health`). Removing a tracepoint does not return a slot. |
| Race detector | Apps built with `-race` are not supported: the patcher rewrites function prologues and `checkptr` aborts. |

The server runs inside your process and patches live machine code. Treat it as a
development / staging tool and do not expose port 8888 to untrusted networks.

See [API.md](API.md) for the HTTP/WebSocket contract and [CHANGELOG.md](CHANGELOG.md)
for release history. Licensed under the Elastic License 2.0
([LICENSE](LICENSE)); third-party notices are in [NOTICE](NOTICE).

## Donate

If this project helps you, a small donation goes a long way—help fund the next feature.

- Address: `XKO6286115da50b9ee07a85d700b72600648e3c4c8f`

<img src="usdt_wallet.png" alt="Donate QR" width="260" />

<a href="https://www.buymeacoffee.com/backman">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy me a coffee" width="150" />
</a>
