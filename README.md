# CodeBull Setup

CodeBull is a dynamic instrumentation library for Go applications.

## Requirements

**Important:** This project only supports Go versions **1.22.x** and **1.26.x**. Other Go versions are not supported.

Ensure you have Go 1.22.x or Go 1.26.x installed.

## Quick Start

### 1. Installation

Ensure you have Go 1.22.x or Go 1.26.x installed.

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

You **must** compile your application with the following flags to enable DWARF location lists:

```bash
go build -gcflags="-dwarflocationlists=true" -o myapp .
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
    -gcflags=" -dwarflocationlists=true -N -l" \
    -ldflags="-w=0 -s=0 -compressdwarf=false" \
    -o demo_bin ./demo/simple_demo.go

./demo_bin
```
## Requirements

- Go 1.22.x or 1.26.x
- Linux (for current build scripts and Ptrace usage)

## Donate

If this project helps you, a small donation goes a long way—help fund the next feature.

- Address: `XKO6286115da50b9ee07a85d700b72600648e3c4c8f`

<img src="usdt_wallet.png" alt="Donate QR" width="260" />

<a href="https://www.buymeacoffee.com/backman">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy me a coffee" width="150" />
</a>
