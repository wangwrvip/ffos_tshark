package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 统一错误码（与设计文档一致）。
var (
	errInvalidRequest     = errors.New("INVALID_REQUEST")
	errInvalidFilter      = errors.New("INVALID_FILTER")
	errUpstream           = errors.New("UPSTREAM_ERROR")
	errNotFound           = errors.New("NOT_FOUND")
	errCaptureStart       = errors.New("CAPTURE_START_FAILED")
	errCaptureStartFailed = errCaptureStart
	errRuntimeUnavailable = fmt.Errorf("%w: tshark 运行时不可用（缺少 bin/tshark 或 bin/dumpcap）", errUpstream)
)

// apiError 统一 JSON 错误信封：{"error":{"code":"...","message":"..."}}。
type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError 输出错误信封；按错误类型映射状态码与错误码。
func writeError(w http.ResponseWriter, err error) {
	code, status, msg := classifyError(err)
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: msg}})
}

// classifyError 把内部错误映射为 (错误码, HTTP 状态码, 可读消息)。
func classifyError(err error) (string, int, string) {
	switch {
	case errors.Is(err, errInvalidRequest):
		return "INVALID_REQUEST", http.StatusBadRequest, cleanMessage(err, "INVALID_REQUEST")
	case errors.Is(err, errInvalidFilter):
		return "INVALID_FILTER", http.StatusBadRequest, cleanMessage(err, "INVALID_FILTER")
	case errors.Is(err, errNotFound):
		return "NOT_FOUND", http.StatusNotFound, "会话或数据不存在"
	case errors.Is(err, errCaptureStart):
		return "CAPTURE_START_FAILED", http.StatusInternalServerError, cleanMessage(err, "CAPTURE_START_FAILED")
	case errors.Is(err, errUpstream):
		return "UPSTREAM_ERROR", http.StatusBadGateway, cleanMessage(err, "UPSTREAM_ERROR")
	default:
		return "INTERNAL_ERROR", http.StatusInternalServerError, err.Error()
	}
}

// cleanMessage 去掉包装错误里的哨兵错误前缀，保留用户可读消息。
func cleanMessage(err error, sentinel string) string {
	msg := err.Error()
	prefix := sentinel + ": "
	if strings.HasPrefix(msg, prefix) {
		msg = strings.TrimPrefix(msg, prefix)
	}
	return msg
}

// server 聚合运行时、会话管理器、字段索引与事件订阅。
type server struct {
	rt              *Runtime
	mgr             *captureManager
	fields          *fieldsIndex
	mu              sync.Mutex
	subs            map[chan struct{}]struct{} // SSE 订阅者
	version         string
	interfacesCache interfacesCache
}

// interfacesCache 缓存 dumpcap -D 结果 5 秒，避免频繁拉起子进程。
type interfacesCache struct {
	mu      sync.Mutex
	items   []InterfaceInfo
	fetched time.Time
}

// InterfaceInfo 是一个可抓包网络接口的描述。
type InterfaceInfo struct {
	Name         string `json:"name"`
	Desc         string `json:"desc"`
	Loopback     bool   `json:"loopback"`
	LoopbackHint bool   `json:"-"`
}

// newServer 构造服务。
func newServer(rt *Runtime, mgr *captureManager) *server {
	s := &server{
		rt:      rt,
		mgr:     mgr,
		fields:  &fieldsIndex{rt: rt},
		subs:    map[chan struct{}]struct{}{},
		version: rt.Version(),
	}
	mgr.onChanged = s.broadcast
	return s
}

// broadcast 通知所有 SSE 订阅者有状态/数据变化。
func (s *server) broadcast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// subscribe 注册一个 SSE 订阅者，返回通道与取消函数。
func (s *server) subscribe() (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

// Handler 返回路由后的 http.Handler（所有路径相对应用根）。
func (s *server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/interfaces", s.handleInterfaces)
	mux.HandleFunc("/api/fields", s.handleFields)
	mux.HandleFunc("/api/captures", s.handleCaptures)         // GET 列表 / POST 开始
	mux.HandleFunc("/api/captures/", s.handleCaptureSubroute) // /{id} 及子路径
	mux.HandleFunc("/api/import", s.handleImport)
	// 静态资源：ui/（工作目录相对路径），兜底返回 index.html。
	uiDir := filepath.Join(".", "ui")
	fs := http.FileServer(http.Dir(uiDir))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, errNotFound)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "" {
			http.ServeFile(w, r, filepath.Join(uiDir, "index.html"))
			return
		}
		fs.ServeHTTP(w, r)
	})
	return mux
}

// handleHealth 返回服务与运行时健康状态。
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, errNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"tsharkAvailable":   s.rt.Available(),
		"version":           s.version,
		"capinfosAvailable": isExecutable(s.rt.Capinfos),
	})
}

// handleInterfaces 返回接口列表（支持 q 过滤）。
func (s *server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, errNotFound)
		return
	}
	if !s.rt.Available() {
		writeError(w, errRuntimeUnavailable)
		return
	}
	q := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("q")))
	items := s.listInterfaces()
	out := make([]InterfaceInfo, 0, len(items))
	for _, it := range items {
		if q != "" && !strings.Contains(strings.ToLower(it.Name), q) && !strings.Contains(strings.ToLower(it.Desc), q) {
			continue
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": out})
}

// listInterfaces 调用 dumpcap -D -M 获取接口列表（结果缓存 5 秒）。
func (s *server) listInterfaces() []InterfaceInfo {
	c := &s.interfacesCache
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.fetched) < 5*time.Second && c.items != nil {
		return c.items
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := s.rt.command(ctx, s.rt.Dumpcap, "-D", "-M")
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	_ = cmd.Run() // 非 root 时 dumpcap 也可能返回非零但已输出接口列表
	items := parseDumpcapInterfaces(out.String())
	c.items = items
	c.fetched = time.Now()
	return items
}

// parseDumpcapInterfaces 解析 dumpcap -D -M 输出：
// 每行形如 "1. enp2s0\t\t\t0\t192.168.50.33\tnetwork\t" 或 "1. lo            Loopback"。
func parseDumpcapInterfaces(output string) []InterfaceInfo {
	var out []InterfaceInfo
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		// 去掉序号前缀 "N. "。
		rest := line
		if idx := strings.Index(rest, ". "); idx > 0 && idx <= 4 {
			rest = rest[idx+2:]
		}
		var name, desc string
		if strings.Contains(rest, "\t") {
			fields := strings.Split(rest, "\t")
			name = strings.TrimSpace(fields[0])
			// 字段：名称, 描述, ?, 编号, IP, 类型, ...
			for _, f := range fields[1:] {
				f = strings.TrimSpace(f)
				if f != "" && f != "0" && f != "network" && !isDigits(f) && !strings.Contains(f, ".") {
					if desc == "" {
						desc = f
					}
				}
			}
			if desc == "" {
				for _, f := range fields[1:] {
					f = strings.TrimSpace(f)
					if strings.Contains(f, ".") && isDigitsHost(f) {
						desc = f
						break
					}
				}
			}
		} else {
			parts := strings.Fields(rest)
			if len(parts) > 0 {
				name = parts[0]
				desc = strings.TrimSpace(strings.TrimPrefix(rest, name))
			}
		}
		if name == "" {
			continue
		}
		info := InterfaceInfo{Name: name, Desc: desc}
		low := strings.ToLower(name + " " + desc)
		info.Loopback = strings.Contains(low, "loopback")
		out = append(out, info)
	}
	return out
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

func isDigitsHost(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if !isDigits(p) {
			return false
		}
	}
	return true
}

// handleFields 返回字段/协议名索引（支持 q 过滤与 limit）。
func (s *server) handleFields(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, errNotFound)
		return
	}
	if !s.rt.Available() {
		writeJSON(w, http.StatusOK, map[string]any{"fields": []string{}, "protocols": []string{}, "warning": "tshark 运行时不可用"})
		return
	}
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	fields, protos := s.fields.search(q, limit)
	writeJSON(w, http.StatusOK, map[string]any{"fields": fields, "protocols": protos})
}

// handleCaptures 处理 /api/captures：GET 列表，POST 开始抓包。
func (s *server) handleCaptures(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := s.mgr.list()
		out := make([]CaptureSummary, 0, len(list))
		for _, c := range list {
			out = append(out, s.mgr.summary(c))
		}
		writeJSON(w, http.StatusOK, map[string]any{"captures": out})
	case http.MethodPost:
		var cfg CaptureConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&cfg); err != nil {
			writeError(w, fmt.Errorf("%w: 请求体解析失败：%v", errInvalidRequest, err))
			return
		}
		cap, err := s.mgr.start(cfg)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"captureId": cap.ID, "state": cap.State, "capture": s.mgr.summary(cap),
		})
	default:
		writeError(w, errInvalidRequest)
	}
}

// handleCaptureSubroute 处理 /api/captures/{id} 及其子路径。
func (s *server) handleCaptureSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/captures/")
	if rest == "" {
		writeError(w, errNotFound)
		return
	}
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	cap, ok := s.mgr.get(id)
	if !ok {
		writeError(w, errNotFound)
		return
	}
	if len(parts) == 1 || parts[1] == "" {
		s.handleCaptureItem(w, r, cap)
		return
	}
	sub := parts[1]
	switch {
	case sub == "stop":
		s.handleStop(w, r, cap)
	case sub == "packets":
		s.handlePackets(w, r, cap)
	case strings.HasPrefix(sub, "packets/"):
		numStr := strings.TrimPrefix(sub, "packets/")
		numStr = strings.TrimSuffix(numStr, "/detail")
		no, err := strconv.Atoi(numStr)
		if err != nil || no <= 0 {
			writeError(w, errInvalidRequest)
			return
		}
		s.handlePacketDetail(w, r, cap, no)
	case sub == "stats":
		s.handleStats(w, r, cap)
	case sub == "export":
		s.handleExport(w, r, cap)
	case sub == "events":
		s.handleEvents(w, r, cap)
	default:
		writeError(w, errNotFound)
	}
}

// handleCaptureItem 处理 GET/DELETE /api/captures/{id}。
func (s *server) handleCaptureItem(w http.ResponseWriter, r *http.Request, cap *Capture) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.mgr.summary(cap))
	case http.MethodDelete:
		if err := s.mgr.remove(cap.ID); err != nil {
			writeError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, errInvalidRequest)
	}
}

// handleStop 处理 POST /api/captures/{id}/stop。
func (s *server) handleStop(w http.ResponseWriter, r *http.Request, cap *Capture) {
	if r.Method != http.MethodPost {
		writeError(w, errInvalidRequest)
		return
	}
	if err := s.mgr.stop(cap); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"captureId": cap.ID, "state": s.mgr.summary(cap).State})
}

// handlePackets 处理 GET /api/captures/{id}/packets。
func (s *server) handlePackets(w http.ResponseWriter, r *http.Request, cap *Capture) {
	if r.Method != http.MethodGet {
		writeError(w, errInvalidRequest)
		return
	}
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	filter := q.Get("filter")
	rows, total, parsedThrough, err := s.mgr.getPackets(cap, filter, offset, limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total": total, "packets": rows, "parsedThroughPacket": parsedThrough,
		"offset": offset, "limit": limit, "filter": filter,
	})
}

// handlePacketDetail 处理 GET /api/captures/{id}/packets/{n}/detail。
func (s *server) handlePacketDetail(w http.ResponseWriter, r *http.Request, cap *Capture, no int) {
	if r.Method != http.MethodGet {
		writeError(w, errInvalidRequest)
		return
	}
	tree, hex, err := s.mgr.packetDetail(cap, no)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"number": no, "tree": tree, "hex": hex})
}

// handleStats 处理 GET /api/captures/{id}/stats?type=&proto=&filter=。
func (s *server) handleStats(w http.ResponseWriter, r *http.Request, cap *Capture) {
	if r.Method != http.MethodGet {
		writeError(w, errInvalidRequest)
		return
	}
	q := r.URL.Query()
	typ := q.Get("type")
	if typ == "" {
		typ = "conv"
	}
	text, err := s.mgr.getStats(cap, typ, q.Get("proto"), q.Get("filter"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": typ, "text": text})
}

// handleExport 处理 GET /api/captures/{id}/export?format=&filter= 下载。
func (s *server) handleExport(w http.ResponseWriter, r *http.Request, cap *Capture) {
	if r.Method != http.MethodGet {
		writeError(w, errInvalidRequest)
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = "pcapng"
	}
	path, cleanup, err := s.mgr.exportCapture(cap, format, q.Get("filter"))
	if err != nil {
		writeError(w, err)
		return
	}
	defer cleanup()
	f, err := os.Open(path)
	if err != nil {
		writeError(w, fmt.Errorf("%w: 导出文件不可读", errUpstream))
		return
	}
	defer f.Close()
	filename := fmt.Sprintf("%s-%s%s", cap.ID, time.Now().Format("20060102-150405"), fileExtForFormat(format))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	if st, err := f.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	}
	_, _ = io.Copy(w, f)
}

// handleEvents 处理 GET /api/captures/{id}/events（SSE）：推送状态、接收/丢包统计与包游标。
func (s *server) handleEvents(w http.ResponseWriter, r *http.Request, cap *Capture) {
	if r.Method != http.MethodGet {
		writeError(w, errInvalidRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, errInvalidRequest)
		return
	}
	ch, cancel := s.subscribe()
	defer cancel()
	writeEvent := func(event string, data any) bool {
		b, err := json.Marshal(data)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	// 首次立即推送一次当前状态。
	if !writeEvent("stats", s.mgr.summary(cap)) {
		return
	}
	if cap.State == CaptureStateStopped || cap.State == CaptureStateFailed {
		writeEvent("stopped", s.mgr.summary(cap))
		return
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if !writeEvent("stats", s.mgr.summary(cap)) {
				return
			}
		case <-ch:
			summary := s.mgr.summary(cap)
			if !writeEvent("stats", summary) {
				return
			}
			if summary.State != CaptureStateRunning {
				writeEvent("stopped", summary)
				return
			}
		}
	}
}

// handleImport 处理 POST /api/import：上传已有 pcap/pcapng 文件作为离线会话。
func (s *server) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, errInvalidRequest)
		return
	}
	if !s.rt.Available() {
		writeError(w, errRuntimeUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 100<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, fmt.Errorf("%w: 需要 multipart 上传", errInvalidRequest))
		return
	}
	var filePart io.ReadCloser
	var filename string
	for {
		part, nextErr := mr.NextPart()
		if nextErr != nil {
			break
		}
		if part.FormName() == "file" {
			filePart = part
			filename = part.FileName()
			break
		}
		_ = part.Close()
	}
	if filePart == nil {
		writeError(w, fmt.Errorf("%w: 缺少 file 字段", errInvalidRequest))
		return
	}
	defer filePart.Close()
	cap, err := s.mgr.importFile(filename, filePart)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"captureId": cap.ID, "capture": s.mgr.summary(cap)})
}
