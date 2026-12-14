//go:build !go1.27

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xbu11/codebull/pkg/debugflag"
	"github.com/0xbu11/codebull/pkg/duration"
	"github.com/0xbu11/codebull/pkg/function"
	"github.com/0xbu11/codebull/pkg/harvest"
	"github.com/0xbu11/codebull/pkg/instrument"
	"github.com/0xbu11/codebull/pkg/ratelimit"
	"github.com/0xbu11/codebull/pkg/codebull"
	"github.com/0xbu11/codebull/pkg/variable"
	"github.com/gorilla/websocket"
)


type Request struct {
	Action string           `json:"action"`
	Point  instrument.Point `json:"point"`
}


type Response struct {
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

const (
	ErrCodeCopyLimitExceeded = "COPY_LIMIT_EXCEEDED"
)

type traceStatusResponse struct {
	Status            string            `json:"status"`
	Pattern           string            `json:"pattern"`
	Line              int               `json:"line"`
	Instrumented      bool              `json:"instrumented"`
	Address           uint64            `json:"address,omitempty"`
	VariableNames     []string          `json:"variable_names,omitempty"`
	CollectStacktrace bool              `json:"collect_stacktrace"`
	Types             []string          `json:"types,omitempty"`
	RateLimit         *ratelimit.Config `json:"rate_limit,omitempty"`
	EndLine           int               `json:"end_line,omitempty"`
	Duration          *durationStatus   `json:"duration,omitempty"`
}

type durationStatus struct {
	PairID       uint64 `json:"pair_id"`
	PendingPairs int    `json:"pending_pairs"`
	duration.Stats
}

type variableInformationResponse struct {
	Status    string                 `json:"status"`
	Pattern   string                 `json:"pattern"`
	Line      int                    `json:"line"`
	Variables []variable.VariableDTO `json:"variables"`
}

const (
	ActionRegister         = "register"
	ActionUnregister       = "unregister"
	ActionRegisterGlobal   = "register_global_monitor"
	ActionUnregisterGlobal = "unregister_global_monitor"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true // Allow all origins for now
	},
}


type Server struct {
	manager   *instrument.Manager
	clients   map[*websocket.Conn]*wsClient
	clientsMu sync.RWMutex

	createPointFn           func(fileName, functionName string, line int, variableNames []string, collectStacktrace bool, types []instrument.InstrumentType, ratelimitCfg *ratelimit.Config) error
	createPointAtAddressFn  func(functionName string, addr uint64, variableNames []string, collectStacktrace bool, types []instrument.InstrumentType, ratelimitCfg *ratelimit.Config) error
	removePointByFunctionFn func(functionName string, line int) error
	removePointByAddressFn  func(functionName string, addr uint64) error
	listVariablesFn         func(functionName string, line int, layer int) ([]variable.VariableDTO, error)
	createDurationPointFn   func(fileName, functionName string, line, endLine int, opts instrument.DurationOptions) error
	removeDurationPointFn   func(functionName string, line, endLine int) error

	globalMonitor *GlobalMonitorManager
}

type traceListEntry struct {
	Pattern           string   `json:"pattern"`
	Line              int      `json:"line"`
	EndLine           int      `json:"end_line,omitempty"`
	Types             []string `json:"types"`
	VariableNames     []string `json:"variable_names"`
	CollectStacktrace bool     `json:"collect_stacktrace"`
}

type traceListResponse struct {
	Status              string              `json:"status"`
	Count               int                 `json:"count"`
	Traces              []traceListEntry    `json:"traces"`
	GlobalMonitorsCount int                 `json:"global_monitors_count"`
	GlobalMonitors      []GlobalMonitorInfo `json:"global_monitors"`
}

type wsClient struct {
	conn *websocket.Conn
	mu   sync.Mutex
}


func NewServer(manager *instrument.Manager) *Server {
	s := &Server{
		manager: manager,
		clients: make(map[*websocket.Conn]*wsClient),
	}


	locator, _ := function.NewLocatorForSelf() // Or use manager's locator if available
	s.globalMonitor = NewGlobalMonitorManager(locator, s.Broadcast)


	harvest.SetOnReport(s.Broadcast)




	duration.SetOnSample(func(sm duration.Sample) {
		s.Broadcast(durationReport(sm))
	})

	return s
}





func durationReport(sm duration.Sample) harvest.ReportData {
	return harvest.ReportData{
		FunctionName: sm.FunctionName,
		Line:         sm.EntryLine,
		Variables: []harvest.VariableValue{
			{Name: "__duration_ns", Value: strconv.FormatInt(sm.DurationNs, 10), Type: "int64"},
			{Name: "__goid", Value: strconv.FormatInt(sm.Goid, 10), Type: "int64"},
		},
		StackTrace: harvest.SymbolizePCs(sm.PCs()),
	}
}

func parseVariableNames(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(values))
	var variableNames []string
	for _, raw := range values {
		for _, name := range strings.Split(raw, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			variableNames = append(variableNames, name)
		}
	}

	return variableNames
}

func parseCollectStacktrace(value string) (bool, error) {
	if value == "" {
		return false, nil
	}
	return strconv.ParseBool(value)
}

func (s *Server) listVariables(functionName string, line int, layer int) ([]variable.VariableDTO, error) {
	fn, err := s.manager.GetFunction(functionName)
	if err != nil {
		return nil, err
	}




	_ = line

	return variable.BuildDTOs(fn.Variables, layer), nil
}


func (s *Server) HandleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	used, limit, refunds := codebull.CopyFunctionUsage()
	json.NewEncoder(w).Encode(map[string]any{
		"name": "Ego Shadow Process",


		"duration_available": duration.RuntimeHooksReady(),



		"copy_budget": map[string]any{
			"used":               used,
			"limit":              limit,
			"remaining":          max(limit-used, 0),
			"refunds_on_removal": refunds,
			"note":               "Counts function copies made, not points currently installed. Removing a tracepoint does not return a slot, and re-registering the same function spends another.",
		},
	})
}


func (s *Server) HandleTrace(w http.ResponseWriter, r *http.Request) {

	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	query := r.URL.Query()
	pattern := query.Get("pattern")
	lineStr := query.Get("line")
	variableNames := parseVariableNames(query["variable"])
	collectStacktrace, err := parseCollectStacktrace(query.Get("collect_stacktrace"))
	if err != nil {
		http.Error(w, "collect_stacktrace must be a valid boolean", http.StatusBadRequest)
		return
	}

	if pattern == "" || lineStr == "" {
		http.Error(w, "pattern and line are required", http.StatusBadRequest)
		return
	}


	var line int
	fmt.Sscanf(lineStr, "%d", &line)

	pointType := query.Get("type")
	endLine := 0
	if raw := query.Get("end_line"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {

			http.Error(w, "end_line must be a non-negative integer", http.StatusBadRequest)
			return
		}
		endLine = parsed
	}
	if pointType == "duration" && (r.Method == "GET" || r.Method == "DELETE") {
		s.handleDurationTrace(w, r, pattern, line, endLine, collectStacktrace)
		return
	}

	if r.Method == "GET" {
		createPoint := s.createPointFn
		if createPoint == nil {
			createPoint = s.manager.CreatePoint
		}
		if err := createPoint("", pattern, line, variableNames, collectStacktrace, []instrument.InstrumentType{instrument.Logging}, nil); err != nil {
			code, status := classifyError(err)
			writeJSONError(w, status, code, fmt.Sprintf("failed to register trace: %v", err))
			debugflag.Printf("Failed to register trace %s:%d: %v", pattern, line, err)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		debugflag.Printf("Registered trace: %s:%d variables=%v collect_stacktrace=%t", pattern, line, variableNames, collectStacktrace)

	} else if r.Method == "POST" {
		var req struct {
			Point struct {
				Pattern           string            `json:"pattern"`
				Line              int               `json:"line"`
				VariableNames     []string          `json:"variable_names"`
				CollectStacktrace bool              `json:"collect_stacktrace"`
				RateLimit         *ratelimit.Config `json:"rate_limit"`
			} `json:"point"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}

		p := req.Point
		createPoint := s.createPointFn
		if createPoint == nil {
			createPoint = s.manager.CreatePoint
		}
		if err := createPoint("", p.Pattern, p.Line, p.VariableNames, p.CollectStacktrace, []instrument.InstrumentType{instrument.Logging}, p.RateLimit); err != nil {
			code, status := classifyError(err)
			writeJSONError(w, status, code, fmt.Sprintf("failed to register trace: %v", err))
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		debugflag.Printf("Registered trace (via POST): %s:%d variables=%v ratelimit=%v", p.Pattern, p.Line, p.VariableNames, p.RateLimit)

	} else if r.Method == "DELETE" {

		removePointByFunction := s.removePointByFunctionFn
		if removePointByFunction == nil {
			removePointByFunction = s.manager.RemovePointByFunction
		}
		if err := removePointByFunction(pattern, line); err != nil {
			code, status := classifyError(err)
			writeJSONError(w, status, code, fmt.Sprintf("failed to unregister trace: %v", err))
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		debugflag.Printf("Unregistered trace: %s:%d", pattern, line)
	} else {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}






func (s *Server) handleDurationTrace(w http.ResponseWriter, r *http.Request, pattern string, line, endLine int, collectStacktrace bool) {
	span := fmt.Sprintf("%d-%d", line, endLine)
	if endLine <= 0 {
		span = fmt.Sprintf("%d-<function exit>", line)
	}

	if r.Method == "GET" {
		createDuration := s.createDurationPointFn
		if createDuration == nil {
			createDuration = func(fileName, functionName string, line, endLine int, opts instrument.DurationOptions) error {
				return s.manager.CreateDurationPointWithOptions(fileName, functionName, line, endLine, opts)
			}
		}
		if err := createDuration("", pattern, line, endLine, instrument.DurationOptions{CollectStacktrace: collectStacktrace}); err != nil {
			code, status := classifyError(err)
			writeJSONError(w, status, code, fmt.Sprintf("failed to register duration trace: %v", err))
			debugflag.Printf("Failed to register duration trace %s:%s: %v", pattern, span, err)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		debugflag.Printf("Registered duration trace: %s:%s collect_stacktrace=%t", pattern, span, collectStacktrace)
		return
	}

	removeDuration := s.removeDurationPointFn
	if removeDuration == nil {
		removeDuration = s.manager.RemoveDurationPoint
	}
	if err := removeDuration(pattern, line, endLine); err != nil {
		code, status := classifyError(err)
		writeJSONError(w, status, code, fmt.Sprintf("failed to unregister duration trace: %v", err))
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	debugflag.Printf("Unregistered duration trace: %s:%s", pattern, span)
}



func (s *Server) HandleTraceList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	active := s.manager.ListActive()
	resp := traceListResponse{
		Status: "ok",
		Traces: make([]traceListEntry, 0, len(active)),
	}
	for _, a := range active {
		types := make([]string, 0, len(a.Types))
		for _, t := range a.Types {
			types = append(types, t.String())
		}
		names := a.VariableNames
		if names == nil {
			names = []string{}
		}
		resp.Traces = append(resp.Traces, traceListEntry{
			Pattern: a.Pattern, Line: a.Line, EndLine: a.EndLine,
			Types: types, VariableNames: names, CollectStacktrace: a.CollectStacktrace,
		})
	}
	resp.GlobalMonitors = s.globalMonitor.List()
	resp.GlobalMonitorsCount = len(resp.GlobalMonitors)
	resp.Count = len(resp.Traces) + resp.GlobalMonitorsCount

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}


func (s *Server) HandleTraceAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	removed, err := s.manager.RemoveAll()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "", fmt.Sprintf("failed to remove all traces: %v", err))
		return
	}
	removed += s.globalMonitor.Clear()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"status": "ok", "removed": removed}); err != nil {
		debugflag.Printf("failed to encode trace/all response: %v", err)
	}
	debugflag.Printf("Removed all traces: %d", removed)
}


func (s *Server) HandleTraceStatus(w http.ResponseWriter, r *http.Request) {

	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := r.URL.Query()
	pattern := query.Get("pattern")
	lineStr := query.Get("line")

	if pattern == "" || lineStr == "" {
		http.Error(w, "pattern and line are required", http.StatusBadRequest)
		return
	}

	line, err := strconv.Atoi(lineStr)
	if err != nil {
		http.Error(w, "line must be a valid integer", http.StatusBadRequest)
		return
	}

	resp := traceStatusResponse{
		Status:       "ok",
		Pattern:      pattern,
		Line:         line,
		Instrumented: false,
	}

	points := s.manager.GetPoints(pattern)
	for _, point := range points {
		if point.Line != line {
			continue
		}
		resp.Instrumented = true
		resp.Address = point.Address
		resp.VariableNames = append([]string(nil), point.VariableNames...)
		resp.CollectStacktrace = point.CollectStacktrace
		for _, t := range point.Types {
			resp.Types = append(resp.Types, t.String())
		}
		resp.RateLimit = point.RateLimit
		if point.PairID != 0 {
			if meta, ok := duration.LookupPC(point.Address); ok {
				resp.EndLine = meta.EndLine
			}
			resp.Duration = &durationStatus{
				PairID:       point.PairID,
				PendingPairs: duration.PendingCount(point.PairID),
				Stats:        duration.GetStats(),
			}
		}
		break
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}


func (s *Server) HandleVariableInformation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := r.URL.Query()
	pattern := query.Get("pattern")
	lineStr := query.Get("line")

	if pattern == "" || lineStr == "" {
		http.Error(w, "pattern and line are required", http.StatusBadRequest)
		return
	}

	line, err := strconv.Atoi(lineStr)
	if err != nil {
		http.Error(w, "line must be a valid integer", http.StatusBadRequest)
		return
	}

	layer := 0
	if layerStr := query.Get("layer"); layerStr != "" {
		if l, err := strconv.Atoi(layerStr); err == nil {
			layer = l
		}
	}

	listVariables := s.listVariablesFn
	if listVariables == nil {
		listVariables = s.listVariables
	}

	variables, err := listVariables(pattern, line, layer)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "", fmt.Sprintf("failed to load variable information: %v", err))
		return
	}

	resp := variableInformationResponse{
		Status:    "ok",
		Pattern:   pattern,
		Line:      line,
		Variables: variables,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}


func (s *Server) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		debugflag.Printf("upgrade error: %v", err)
		return
	}
	client := &wsClient{conn: conn}

	s.clientsMu.Lock()
	s.clients[conn] = client
	s.clientsMu.Unlock()

	defer func() {
		s.clientsMu.Lock()
		delete(s.clients, conn)
		s.clientsMu.Unlock()
		conn.Close()
	}()

	for {

		var req Request
		err := conn.ReadJSON(&req)
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				debugflag.Printf("read error: %v", err)
			}
			break
		}


		var resp Response
		switch req.Action {
		case ActionRegister:
			p := req.Point
			fName := ""
			if p.Function != nil {
				fName = p.Function.Name
			}

			if p.Address != 0 {
				createPointAtAddress := s.createPointAtAddressFn
				if createPointAtAddress == nil {
					createPointAtAddress = s.manager.CreatePointAtAddress
				}
				err = createPointAtAddress(fName, p.Address, p.VariableNames, p.CollectStacktrace, p.Types, p.RateLimit)
			} else {
				createPoint := s.createPointFn
				if createPoint == nil {
					createPoint = s.manager.CreatePoint
				}
				err = createPoint(p.File, fName, p.Line, p.VariableNames, p.CollectStacktrace, p.Types, p.RateLimit)
			}

			if err != nil {
				code, _ := classifyError(err)
				resp = Response{Status: "error", Code: code, Message: err.Error()}
			} else {
				resp = Response{Status: "success"}
			}

		case ActionUnregister:

			p := req.Point
			fName := ""
			if p.Function != nil {
				fName = p.Function.Name
			}














			if p.Address != 0 {
				removePointByAddress := s.removePointByAddressFn
				if removePointByAddress == nil {
					removePointByAddress = s.manager.RemovePointByAddress
				}
				err = removePointByAddress(fName, p.Address)
			} else {
				removePointByFunction := s.removePointByFunctionFn
				if removePointByFunction == nil {
					removePointByFunction = s.manager.RemovePointByFunction
				}
				err = removePointByFunction(fName, p.Line)
			}
			if err != nil {
				code, _ := classifyError(err)
				resp = Response{Status: "error", Code: code, Message: err.Error()}
			} else {
				resp = Response{Status: "success"}
			}

		case ActionRegisterGlobal:





			if len(req.Point.VariableNames) == 0 {
				resp = Response{Status: "error", Message: "register_global_monitor: point.variable_names must not be empty"}
			} else if req.Point.Line <= 0 {
				resp = Response{Status: "error", Message: "register_global_monitor: point.line (interval in ms) must be > 0"}
			} else {
				s.globalMonitor.Register(req.Point.VariableNames, req.Point.Line)
				resp = Response{Status: "success"}
			}

		case ActionUnregisterGlobal:
			s.globalMonitor.Unregister(req.Point.VariableNames)
			resp = Response{Status: "success"}

		default:

			continue
		}


		client.mu.Lock()
		writeErr := conn.WriteJSON(resp)
		client.mu.Unlock()
		if writeErr != nil {
			debugflag.Printf("write response error: %v", writeErr)
			break
		}
	}
}

func classifyError(err error) (string, int) {
	if errors.Is(err, codebull.ErrCopyFunctionLimitExceeded) {
		return ErrCodeCopyLimitExceeded, http.StatusTooManyRequests
	}
	return "", http.StatusInternalServerError
}

func writeJSONError(w http.ResponseWriter, statusCode int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(Response{Status: "error", Code: code, Message: message})
}


func (s *Server) Broadcast(data harvest.ReportData) {



	reportData := map[string]interface{}{
		"function_name": data.FunctionName,
		"line":          data.Line,
		"timestamp":     time.Now().Format(time.RFC3339),
		"variables":     data.Variables,
	}
	if len(data.StackTrace) > 0 {
		reportData["stacktrace"] = data.StackTrace
	}

	resp := map[string]interface{}{
		"type":          "report",
		"data":          reportData,
		"function_name": data.FunctionName,
		"line":          data.Line,
		"variables":     data.Variables,
	}

	if len(data.StackTrace) > 0 {
		resp["stacktrace"] = data.StackTrace
	}

	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()

	for conn, client := range s.clients {
		client.mu.Lock()
		err := conn.WriteJSON(resp)
		client.mu.Unlock()
		if err != nil {
			debugflag.Printf("write error: %v", err)
			conn.Close()
		}
	}
}


func (s *Server) HandleRateLimitStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	reg := ratelimit.Global()
	resp := map[string]interface{}{
		"status": "ok",
		"global": reg.GetDefaultConfig(),
		"points": reg.GetAllConfigs(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}


func (s *Server) HandleRateLimitUpdate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var cfg ratelimit.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	ratelimit.Global().SetDefaultLimiter(&cfg)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
