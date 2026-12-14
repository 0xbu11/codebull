# Ego Shadow API Documentation

This document describes the API exposed by the Ego Shadow process. The server provides HTTP endpoints for controlling instrumentation (registering/unregistering traces) and a WebSocket endpoint for streaming real-time trace data.

## Release Notes For Frontend

### Latest Additions

This release adds variable-level filtering for the `/trace` API.

- **New**: `/trace` now accepts the optional `variable` query parameter.
- **New**: `/trace` now accepts the optional `collect_stacktrace` query parameter.
- **New**: `/trace/status` now returns `variable_names` for active trace points.
- **New**: `/trace/status` now returns `collect_stacktrace` for active trace points.
- **New**: `/variable/information` lets frontend query variable metadata before registering a trace.
- **New**: `/variable/information` now recursively resolves struct types and returns nested `fields` within the variable metadata.
- **New**: WebSocket now supports global variable capture via `register_global_monitor` and `unregister_global_monitor`.
- **Updated behavior**: Re-registering the same trace point (`pattern + line`) updates the existing variable filter instead of creating a second trace point.
- **Frontend impact**: If the UI allows choosing variables or stack traces, send the full desired settings each time the user updates the selection.

### Upgrade Summary

Before this release:
- Frontend could only register a trace point by function and line.
- The runtime would read all available variables at that trace point.

After this release:
- Frontend can optionally request only specific variables.
- Frontend can optionally request a stack trace starting at the instrument point.
- Frontend can read back the active variable filter from `/trace/status`.
- Frontend can query variable names and types first, then let users choose which variables to trace.
- Frontend can subscribe to periodic global variable snapshots over the existing WebSocket connection.

## Frontend Development Notes

### CORS (Cross-Origin Resource Sharing)
The server is configured to allow cross-origin requests, which is especially useful for local frontend development.
- **HTTP**: `Access-Control-Allow-Origin: *` is set on all endpoints.
- **WebSocket**: The upgrader allows all origins (`CheckOrigin` returns `true`).

### URL Construction
When building URLs, ensure you use the correct scheme (`http` vs `ws`).
- **REST**: `http://localhost:8888/...`
- **WS**: `ws://localhost:8888/ws`

---

## Integration Flow

A typical frontend application integration follows this lifecycle:

1.  **Connect**: Establish a WebSocket connection to `ws://localhost:8888/ws`.
2.  **Register**: Send a GET request to `/trace` to start tracing a specific function and line.
3.  **Listen**: Receive real-time `TraceEvent` messages over the WebSocket.
4.  **Unregister**: Send a DELETE request to `/trace` to stop tracing.

---

## HTTP Endpoints

### 1. Health Check
Checks if the shadow process is running.

- **URL**: `/health`
- **Method**: `GET`
- **Response**:
  ```json
  {
    "name": "Ego Shadow Process",
    "duration_available": true
  }
  ```
  `duration_available` reports whether duration (latency) instrumentation is usable in this process; see "Register Duration Trace".

### 2. Register Trace
Registers a new instrumentation point at a specific function and line number.

- **URL**: `/trace`
- **Method**: `GET`
- **Query Parameters**:
  | Parameter | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `pattern` | `string` | Yes | The fully qualified function name (e.g., `main.main`). |
  | `line` | `number` | Yes | The line number inside the function to trace. |
  | `variable` | `string` | No | New in this release. Optional variable name filter. When provided, only the named variable is read and reported. This parameter can be repeated or passed as a comma-separated list to read multiple variables. |
  | `collect_stacktrace` | `boolean` | No | Optional. When `true`, the runtime also unwinds and reports the stack trace starting from the instrument point. |

- **Response**:
  ```json
  {
    "status": "ok"
  }
  ```
- **Error Response**: `500 Internal Server Error` if registration fails.

- **Frontend Notes**:
  - A trace point is uniquely identified by `pattern + line`.
  - Re-registering the same trace point does not create a second trace point.
  - If `variable` or `collect_stacktrace` is provided again for the same trace point, the existing settings are replaced with the new ones.
  - Frontend should treat trace registration as an upsert operation for the same `pattern + line`.
  - To watch multiple variables, send them together in one request, for example:
    - `/trace?pattern=main.target&line=81&variable=res&variable=mRes`
    - `/trace?pattern=main.target&line=81&variable=res,mRes`
  - **Field Selection**: You can use dot notation to request specific struct fields. Unrequested fields will be pruned from the captured data. For example:
    - `/trace?pattern=main.target&line=81&variable=mRes.Count`
  - To enable stack traces, add `collect_stacktrace=true`.

### 2b. Register Duration Trace
Measures the wall-clock time of a section of a function on the same goroutine: either the explicit section between two lines (`end_line` given), or — with `end_line` omitted — from the entry line to **whichever return path the call takes** (function-level auto-exit, early returns included). Completed measurements are reported as regular `report` messages whose variables carry `__duration_ns` and `__goid`, so any consumer that computes statistics over numeric variables (min/max/avg/p50/p95/p99) works unchanged.

- **URL**: `/trace`
- **Method**: `GET`
- **Query Parameters**:
  | Parameter | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `pattern` | `string` | Yes | The fully qualified function name. |
  | `line` | `number` | Yes | Entry line of the measured section. |
  | `type` | `string` | Yes | Must be `duration`. |
  | `end_line` | `number` | No | Exit line of the measured section. Must differ from `line`; must be a non-negative integer. `end_line=0` is equivalent to omitting it. **Omit it (or pass `0`) for function-level auto-exit**: the measurement ends at every return path of the function (each `RET`, and tail-call `JMP`s out of the function), so an early return completes the measurement instead of leaking a pending entry. |
  | `collect_stacktrace` | `boolean` | No | Default `false`. When `true`, every completed measurement's `report` also carries `stacktrace` (the instrumented function first, then its callers), exactly like line/variable trace points. The stack is captured after the duration is fixed, so unwinding cost never enters `__duration_ns`. |

- **Examples**:
  - Explicit section: `/trace?pattern=gorm.(*processor).Execute&line=82&type=duration&end_line=140`
  - Function-level auto-exit with callers: `/trace?pattern=main.GetProduct&line=440&type=duration&collect_stacktrace=true`
- **Response**: `{"status": "ok"}`
- **Notes**:
  - With `end_line`, both lines must be in the same function; entry and exit must execute on the same goroutine.
  - Auto-exit pairs are registered, listed (`/trace/list`: `line` = entry line, `end_line` omitted) and removed (`DELETE /trace?...&type=duration` without `end_line`) by the entry line alone. An explicit pair must be removed with its `end_line`.
  - Auto-exit covers every `RET` and every direct tail-call `JMP` that leaves the function. Indirect jumps and jumps that stay inside the function are not exits. Paths that end in a panic or `runtime.Goexit` never reach a return, so they still fall back to the TTL below.
  - Wall time is measured: preemption, IO waits, and lock waits are included. Sections shorter than ~1µs are below the instrument's own overhead.
  - If an explicit `end_line` is skipped (early return, panic, `runtime.Goexit`), or an auto-exit call ends in a panic/`Goexit`, the pending entry is discarded after a TTL (default 60s, `EGO_SHADOW_DURATION_TTL` seconds) and counted in `evicted_entries`.
  - If the goroutine loops back over the entry line before reaching `end_line`, the measurement restarts (counted in `reentered_pairs`).
  - Raw samples are subject to the rate limiter (keyed by the entry PC, so all exits of a pair share one limiter); rate limiting bounds only the raw sample volume, never the counters.
  - `/health` reports `"duration_available": false` when the runtime's goroutine-id offset could not be discovered; duration registration fails in that case.

- **Report Example**:
  ```json
  {
    "type": "report",
    "data": {
      "function_name": "gorm.(*processor).Execute",
      "line": 82,
      "timestamp": "2026-07-17T10:00:00Z",
      "variables": [
        { "name": "__duration_ns", "value": "1834211", "type": "int64" },
        { "name": "__goid", "value": "1042", "type": "int64" }
      ]
    }
  }
  ```

### 3. Unregister Trace
Removes an existing instrumentation point.

- **URL**: `/trace`
- **Method**: `DELETE`
- **Query Parameters**:
  | Parameter | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `pattern` | `string` | Yes | The fully qualified function name. |
  | `line` | `number` | Yes | The line number to remove. |
  | `type` | `string` | No | Pass `duration` to remove a duration pair (with `end_line` for an explicit pair, without it for a function-level auto-exit pair). Pending unmatched entries of the pair are discarded. |
  | `end_line` | `number` | No | With `type=duration`: the exit line of an explicit pair; omit for an auto-exit pair. |

- **Response**:
  ```json
  {
    "status": "ok"
  }
  ```

### 4. Query Trace Status
Checks whether a specific instrumentation point is currently active.

- **URL**: `/trace/status`
- **Method**: `GET`
- **Query Parameters**:
  | Parameter | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `pattern` | `string` | Yes | The fully qualified function name. |
  | `line` | `number` | Yes | The line number to check. |

- **Response**:
  ```json
  {
    "status": "ok",
    "pattern": "main.main",
    "line": 123,
    "instrumented": true,
    "address": 4198400,
    "variable_names": ["result"],
    "collect_stacktrace": true,
    "types": ["Logging"]
  }
  ```

- **Notes**:
  - If the point is not active, `instrumented` will be `false` and `address`/`variable_names`/`types` are omitted.
  - `variable_names` is new in this release.
  - `variable_names` reflects the current active variable filter for that trace point.
  - `collect_stacktrace` reports whether stack unwinding is enabled for that trace point.
  - For duration points (`types: ["Duration"]`, queried by the entry line) the response additionally carries `end_line` (omitted for function-level auto-exit pairs), `collect_stacktrace` as registered, and a `duration` block:
    ```json
    {
      "end_line": 140,
      "duration": {
        "pair_id": 1,
        "pending_pairs": 0,
        "active_pairs": 1,
        "completed": 42,
        "dropped_entries": 0,
        "unmatched_exits": 0,
        "evicted_entries": 0,
        "dropped_samples": 0,
        "reentered_pairs": 0,
        "no_goid_hits": 0
      }
    }
    ```
    `pending_pairs` counts entries of this pair still waiting for their exit; the remaining counters are process-wide totals.

### 4b. List Active Traces

Authoritative list of everything currently instrumented: line/variable trace points, duration pairs and global monitors.

- **URL**: `/trace/list`
- **Method**: `GET` (`OPTIONS` preflight returns 204; other methods return 405)
- **Response** (`200 OK`):

```json
{
  "status": "ok",
  "count": 2,
  "traces": [
    {
      "pattern": "main.ProcessPayment",
      "line": 180,
      "end_line": 195,
      "types": ["Duration"],
      "variable_names": [],
      "collect_stacktrace": false
    }
  ],
  "global_monitors_count": 1,
  "global_monitors": [
    { "variable_names": ["main.counter"], "interval_ms": 1000 }
  ]
}
```

Notes:
- `traces` and `global_monitors` are always JSON arrays (`[]` when empty, never `null`); `variable_names` is likewise always an array.
- A duration pair is listed once: `line` = entry line, `end_line` = exit line (omitted for a function-level auto-exit pair), `types: ["Duration"]`, `collect_stacktrace` as registered. For non-duration points `end_line` is omitted.
- `pattern` is the function name as stored by the agent (the DWARF name; for packages other than `main` it carries the full import path).
- `count == len(traces) + global_monitors_count`. `count == 0` guarantees no active line probes, no duration pairs and no global monitors.
- Traces are sorted by `(pattern, line)`.

### 4c. Remove All Traces

Unregisters every trace point, duration pair and global monitor in one call.

- **URL**: `/trace/all`
- **Method**: `DELETE` (`OPTIONS` preflight returns 204; other methods return 405)
- **Response** (`200 OK`): `{"status": "ok", "removed": 2}`
- `removed` = removed trace points + removed duration pairs (each pair counts once) + removed global monitors.
- Idempotent: when nothing is active it returns `{"status": "ok", "removed": 0}`.
- Afterwards `GET /trace/list` returns `count: 0`, `traces: []`, `global_monitors_count: 0`.
- Error (`500`): `{"status":"error","message":"failed to remove all traces: ..."}`; points that could be removed are still removed.
- Like single-point removal, this does not return copy-budget slots (see `/health` `copy_budget`).

### 5. Variable Information
Returns basic variable metadata for a function and line so the frontend can present selectable variable options before calling `/trace`.

- **URL**: `/variable/information`
- **Method**: `GET`
- **Query Parameters**:
  | Parameter | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `pattern` | `string` | Yes | The fully qualified function name. |
  | `line` | `number` | Yes | The line number the user wants to trace. |
  | `layer` | `number` | No | Optional. The depth of nested fields to resolve. Defaults to 5 if not provided. |

- **Response**:
  ```json
  {
    "status": "ok",
    "pattern": "main.target",
    "line": 81,
    "variables": [
      {
        "name": "res",
        "type": "int"
      },
      {
        "name": "mRes",
        "type": "main.MyStruct",
        "fields": [
          {
            "name": "Count",
            "type": "int"
          },
          {
            "name": "Value",
            "type": "string"
          }
        ]
      }
    ]
  }
  ```

- **Notes**:
  - This endpoint is new in this release.
  - The response is intended for variable picker UIs and currently returns basic metadata only, along with nested `fields` for struct types. Internal Go struct fields (like `str` and `len` for strings) are filtered out for cleaner presentation.
  - `variables[].name` should be used as the value for the `/trace` `variable` query parameter.

---

## WebSocket API

### Streaming Trace Data
Connect to the WebSocket endpoint to receive real-time updates whenever a registered trace point is hit.

- **URL**: `/ws`
- **Protocol**: The server broadcasts JSON messages to all connected clients.
- **Message Direction**: Server -> Client

### Global Variable Capture
The same WebSocket connection also accepts client -> server control messages for periodic global variable capture.

#### Register Global Monitor
Starts a periodic task that reads one or more global variables and pushes them to all WebSocket clients.

- **Action**: `register_global_monitor`
- **Message Direction**: Client -> Server
- **Payload**:
  ```json
  {
    "action": "register_global_monitor",
    "point": {
      "variable_names": ["runtime.allp", "runtime.gomaxprocs"],
      "line": 500
    }
  }
  ```

- **Field Notes**:
  - `point.variable_names`: Required. List of global variable names to capture. An empty list is rejected with `status: "error"`.
  - `point.line`: Required. Reused here as the capture interval in milliseconds. Must be > 0; zero or negative values are rejected with `status: "error"`.
  - The server currently reuses the existing `point` object, so `line` does not represent source code line number for this action.

- **Response**:
  ```json
  {
    "status": "success",
    "message": ""
  }
  ```

#### Unregister Global Monitor
Stops a previously registered global variable capture task.

- **Action**: `unregister_global_monitor`
- **Message Direction**: Client -> Server
- **Payload**:
  ```json
  {
    "action": "unregister_global_monitor",
    "point": {
      "variable_names": ["runtime.allp", "runtime.gomaxprocs"]
    }
  }
  ```

- **Field Notes**:
  - `point.variable_names`: Required. Must match the registered variable list for the task you want to stop.
  - `point.line` is ignored for unregister.

- **Response**:
  ```json
  {
    "status": "success",
    "message": ""
  }
  ```

#### Global Monitor Event Example
When a global monitor task runs, the server emits a normal report message with `function_name` set to `@global`.

```json
{
  "type": "report",
  "data": {
    "function_name": "@global",
    "line": 0,
    "timestamp": "2024-03-20T10:00:00Z",
    "variables": [
      {
        "name": "runtime.allp",
        "value": "<runtime-specific value>"
      },
      {
        "name": "runtime.gomaxprocs",
        "value": 8
      }
    ]
  },
  "function_name": "@global",
  "line": 0,
  "variables": [
    {
      "name": "runtime.allp",
      "value": "<runtime-specific value>"
    },
    {
      "name": "runtime.gomaxprocs",
      "value": 8
    }
  ]
}
```

- **Notes**:
  - Global monitor events are broadcast to all connected WebSocket clients.
  - Global monitor events use `function_name = "@global"` so the frontend can distinguish them from line-level trace events.
  - If a global variable cannot be resolved, the server reports an error string as that variable's value instead of failing the entire event.

### Data Types (TypeScript)

Here are the TypeScript definitions for the data structures sent by the server.

```typescript
// The main message received over WebSocket
interface TraceEvent {
  function_name: string;
  variables: TraceVariable[];
  stacktrace?: StackFrame[];
}

// Represents a single captured variable or metadata
interface TraceVariable {
  name: string;
  value: any; // Currently distinct types are: number (uint64), string (timestamp)
}

interface StackFrame {
  function_name: string;
  file?: string;
  line?: number;
  pc: number;
}

// Common variable names you can expect
type CommonVariableName = "line" | "timestamp";
```

#### Example Message Payload

```json
{
  "function_name": "main.main",
  "stacktrace": [
    {
      "function_name": "main.target",
      "file": "/workspace/demo/main.go",
      "line": 81,
      "pc": 4198400
    }
  ],
  "variables": [
    {
      "name": "line",
      "value": 123
    },
    {
      "name": "timestamp",
      "value": "2024-03-20T10:00:00Z"
    },
    {
      "name": "variableName",
      "value": 42
    }
  ]
}
```

- **`function_name`**: The name of the function where the trace occurred.
- **`stacktrace`**: Present when `collect_stacktrace=true` for the trace point. Frames are ordered from the instrument point outward.
- **`variables`**: A list of variable objects. The server automatically injects `line` and `timestamp`.
   - **`line`**: The line number of the trace.
   - **`timestamp`**: The time the trace occurred (RFC3339 format).
   - **Other variables**: Local variables captured at the trace point.

---

## Rate Limit API

### 1. Get Rate Limit Status
Returns the current global default configuration and all PC-specific active configurations.

- **URL**: `/ratelimit/status`
- **Method**: `GET`
- **Response**:
  ```json
  {
    "status": "ok",
    "global": { "Algorithm": "token_bucket", "Rate": 10, "Burst": 5 },
    "points": {
      "12345678": { "Algorithm": "counter", "Rate": 100 }
    }
  }
  ```

### 2. Update Global Rate Limit
Updates the global default rate limit configuration.

- **URL**: `/ratelimit/update`
- **Method**: `POST`
- **Request Body**:
  ```json
  {
    "Algorithm": "fixed_window",
    "Rate": 50,
    "Window": 1000000000
  }
  ```
- **Supported Algorithms**:
  - `token_bucket`: Uses `Rate` (tokens/sec) and `Burst`.
  - `fixed_window`: Uses `Rate` (limit) and `Window` (ns).
  - `counter`: Uses `Rate` (sample every N-th).
  - `probabilistic`: Uses `Probability` (0.0 - 1.0).

---
