package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestServer 构建使用临时目录的测试服务；runtime 指向一个可切换的临时根目录。
func newTestServer(t *testing.T, withStubRuntime bool) (*server, *RtTestEnv) {
	t.Helper()
	root := t.TempDir()
	env := &RtTestEnv{Root: root}
	if withStubRuntime {
		installStubRuntime(t, env.Root)
	}
	// 切换进程工作目录到临时根，使 newRuntime() 定位到临时目录的 bin/ 与 lib/。
	oldWD, _ := os.Getwd()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	data := filepath.Join(root, "data")
	cfg := filepath.Join(root, "config")
	_ = os.MkdirAll(data, 0o700)
	_ = os.MkdirAll(cfg, 0o700)
	rt := newRuntime(data, cfg)
	_ = rt.EnsureTmpDir()
	mgr := newCaptureManager(rt, data)
	srv := newServer(rt, mgr)
	t.Cleanup(mgr.stopAll)
	return srv, env
}

// RtTestEnv 保存临时运行时根目录，供测试补充桩脚本。
type RtTestEnv struct {
	Root string
}

// installStubRuntime 在 root/bin 放置桩脚本（tshark/dumpcap/capinfos/mergecap），
// 用来替代真实二进制验证命令构造、统计解析与截断处理。
func installStubRuntime(t *testing.T, root string) {
	t.Helper()
	bin := filepath.Join(root, "bin")
	_ = os.MkdirAll(bin, 0o755)
	_ = os.MkdirAll(filepath.Join(root, "share", "wireshark"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "lib"), 0o755)

	// 桩 tshark：--version 输出 TShark (Wireshark) 4.2.2；-r 读取的字段输出依赖环境变量 STUB_MODE。
	tshark := `#!/bin/sh
# 桩 tshark：按 STUB_MODE 返回固定输出
if [ "$1" = "--version" ]; then
  echo "TShark (Wireshark) 4.2.2 (stub)"; exit 0
fi
if [ "$1" = "-G" ] && [ "$2" = "fields" ]; then
  printf 'F\tIPv4 Src\ttcp.port\tFT_UINT16\nF\tSource Address\tip.src\tFT_IPv4\n'; exit 0
fi
if [ "$1" = "-G" ] && [ "$2" = "protocols" ]; then
  printf 'TCP\tTCP\ttcp\tT\tT\tT\nUDP\tUDP\tudp\tT\tT\tT\n'; exit 0
fi
mode="${STUB_TSHARK_MODE:-fields}"
case "$mode" in
  fields)
    printf '1\t0.000000\t10.0.0.1:12345\t10.0.0.2:80\tTCP\t12345 → 80 [SYN]\t54\teth:ip:tcp\n'
    printf '2\t0.100000\t10.0.0.1:5353\t10.0.0.2:53\tUDP\t5353 → 53 Len=0\t42\teth:ip:udp\n'
    exit 0 ;;
  filtered)
    printf '1\t0.000000\t10.0.0.1:12345\t10.0.0.2:80\tTCP\t12345 → 80 [SYN]\t54\teth:ip:tcp\n'
    exit 0 ;;
  cutshort)
    printf '1\t0.000000\t10.0.0.1:12345\t10.0.0.2:80\tTCP\t12345 → 80 [SYN]\t54\teth:ip:tcp\n'
    echo "Running as user x" >&2
    echo 'tshark: The file "capture.pcapng" appears to have been cut short in the middle of a packet.' >&2
    exit 2 ;;
  detail)
    echo "Frame 1: 54 bytes on wire (432 bits), 54 bytes captured"
    echo "    Protocol: TCP"
    echo ""
    echo "0000  00 00 00 00 00 00 00 00  08 00 45 00  ....E."
    exit 0 ;;
  stats)
    echo "TCP Conversations"
    echo "10.0.0.1:12345 <-> 10.0.0.2:80  1 54 bytes"
    exit 0 ;;
  export)
    # 导出：把最小 pcap 字节写入 -w 指定的输出文件（无 -w 时写 stdout）。
    out=""; prev=""
    for a in "$@"; do
      if [ "$prev" = "-w" ]; then out="$a"; fi
      prev="$a"
    done
    if [ -n "$out" ]; then
      printf '\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x00\x00\x00\x00' > "$out"
    else
      printf '\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x00\x00\x00\x00'
    fi
    exit 0 ;;
  badfilter)
    echo "    tcp.portt == 80" >&2
    echo "    ^~~~~~~~~~~~~~~" >&2
    exit 4 ;;
  *)
    exit 0 ;;
esac
`
	// 桩 dumpcap：-D -M 输出接口列表；-d -f 校验 BPF；-i 抓包生成 pcapng，退出时在 stderr 输出
	// received/dropped 汇总行（不输出 -S 统计行）。
	dumpcap := `#!/bin/sh
# 桩 dumpcap
args="$*"
case "$args" in
  *"-D"*)
    printf '1. enp2s0\t\t\t0\t192.168.50.33\tnetwork\t\n2. lo\t\t\t0\t127.0.0.1\tnetwork\t\n'
    exit 0 ;;
  *"-d"*)
    # -d -f <filter>：非法过滤器输出解析错误
    if echo "$args" | grep -q "porttt"; then
      echo "can't parse filter expression: syntax error" >&2
      exit 1
    fi
    echo "(000) ldh [12]"
    exit 0 ;;
esac
# 抓包：解析 -w 输出路径，写 pcapng 头与包；dumpcap 4.2.2 抓包期间不会输出 -S 统计
# （-S 与 -b 环形互斥），只有退出时在 stderr 输出 received/dropped 汇总行。
# 若参数里出现 -S（与真实 dumpcap 一样视为 run_once 冲突），按真实错误退出以守住回归。
case " $args " in
  *" -S "*)
    echo "dumpcap: Ring buffer requested, but a capture isn't being done." >&2
    exit 1 ;;
esac
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-w" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] && printf 'stub pcapng' > "$out"
sleep 1
echo "Packets received/dropped on interface 'lo': 200/3 (pcap:0/dumpcap:3/flushed:0/ps_ifdrop:0) (98.5%)" >&2
exit 0
`
	mergecap := `#!/bin/sh
# 桩 mergecap：-w <out> <files...>
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-w" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] && printf 'merged pcapng' > "$out"
exit 0
`
	for name, content := range map[string]string{
		"tshark": tshark, "dumpcap": dumpcap, "capinfos": "#!/bin/sh\necho capinfos\n",
		"mergecap": mergecap,
	} {
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func doJSON(t *testing.T, h http.Handler, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

// TestHealth 验证 /api/health 返回运行时可用状态。
func TestHealth(t *testing.T) {
	srv, _ := newTestServer(t, true)
	w, body := doJSON(t, srv.Handler(), http.MethodGet, "/api/health", "")
	if w.Code != http.StatusOK || body["ok"] != true || body["tsharkAvailable"] != true {
		t.Fatalf("health = %d %+v", w.Code, body)
	}
	if body["version"] != "4.2.2" {
		t.Fatalf("version = %v", body["version"])
	}
}

// TestInterfacesFilter 验证接口列表与 q 过滤。
func TestInterfacesFilter(t *testing.T) {
	srv, _ := newTestServer(t, true)
	w, body := doJSON(t, srv.Handler(), http.MethodGet, "/api/interfaces", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	list, _ := body["interfaces"].([]any)
	if len(list) != 2 {
		t.Fatalf("interfaces = %+v", body)
	}
	w2, body2 := doJSON(t, srv.Handler(), http.MethodGet, "/api/interfaces?q=lo", "")
	list2, _ := body2["interfaces"].([]any)
	if w2.Code != http.StatusOK || len(list2) != 1 {
		t.Fatalf("filtered interfaces = %+v", body2)
	}
}

// TestCaptureStartStop 验证开始/停止抓包、统计解析与状态。
func TestCaptureStartStop(t *testing.T) {
	srv, _ := newTestServer(t, true)
	w, body := doJSON(t, srv.Handler(), http.MethodPost, "/api/captures",
		`{"interface":"lo","filter":"tcp port 80","bufferMiB":16,"ringFilesizeMB":64,"ringFiles":4}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("start = %d %s", w.Code, w.Body.String())
	}
	id, _ := body["captureId"].(string)
	if id == "" {
		t.Fatalf("missing captureId: %+v", body)
	}
	// 等待桩 dumpcap 输出第二次统计（约 1s）。
	waitFor(t, 3*time.Second, func() bool {
		c, ok := srv.mgr.get(id)
		if !ok {
			return false
		}
		s := srv.mgr.summary(c)
		return s.Received >= 200 && s.Dropped == 3
	})
	c, _ := srv.mgr.get(id)
	sum := srv.mgr.summary(c)
	if sum.Dropped != 3 || sum.Received < 200 {
		t.Fatalf("stats = %+v", sum)
	}
	w2, _ := doJSON(t, srv.Handler(), http.MethodPost, "/api/captures/"+id+"/stop", "")
	if w2.Code != http.StatusOK {
		t.Fatalf("stop = %d", w2.Code)
	}
}

// TestInvalidCaptureRequest 验证非法配置与非法 BPF 过滤返回错误。
func TestInvalidCaptureRequest(t *testing.T) {
	srv, _ := newTestServer(t, true)
	w, body := doJSON(t, srv.Handler(), http.MethodPost, "/api/captures", `{"interface":""}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty iface = %d %+v", w.Code, body)
	}
	w2, body2 := doJSON(t, srv.Handler(), http.MethodPost, "/api/captures", `{"interface":"lo","filter":"tcp porttt 80"}`)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("bad bpf = %d %+v", w2.Code, body2)
	}
}

// TestRuntimeUnavailable 验证随包运行时缺失时的降级。
func TestRuntimeUnavailable(t *testing.T) {
	srv, _ := newTestServer(t, false)
	_, body := doJSON(t, srv.Handler(), http.MethodGet, "/api/health", "")
	if body["tsharkAvailable"] != false {
		t.Fatalf("health = %+v", body)
	}
	w, _ := doJSON(t, srv.Handler(), http.MethodGet, "/api/interfaces", "")
	if w.Code != http.StatusBadGateway {
		t.Fatalf("interfaces without runtime = %d", w.Code)
	}
}

// TestParseTruncatedFile 验证截断文件只读取已完整包且不致命。
func TestParseTruncatedFile(t *testing.T) {
	srv, env := newTestServer(t, true)
	cap := &Capture{ID: "c-x", Config: CaptureConfig{Interface: "lo"}, State: CaptureStateStopped,
		Dir: t.TempDir(), stoppedCh: make(chan struct{}), fileStates: map[string]*fileParseState{}}
	// 准备一个被识别为采集文件名的文件。
	_ = os.WriteFile(filepath.Join(cap.Dir, "capture.pcapng"), []byte("partial"), 0o600)
	t.Setenv("STUB_TSHARK_MODE", "cutshort")
	srv.mgr.parseOnce(cap)
	sum := srv.mgr.summary(cap)
	if sum.Packets != 1 {
		t.Fatalf("cutshort packets = %d, want 1", sum.Packets)
	}
	if sum.Error != "" {
		t.Fatalf("cutshort error should be ignored: %q", sum.Error)
	}
	_ = env
}

// TestPacketDetailStatsExport 验证单包详情、统计与导出接口。
func TestPacketDetailStatsExport(t *testing.T) {
	srv, env := newTestServer(t, true)
	cap, err := srv.mgr.importFile("sample.pcap", strings.NewReader("pcapdata"))
	if err != nil {
		t.Fatal(err)
	}
	// 导入时 parseOnce 已运行；切换桩模式为 detail。
	_ = env
	t.Setenv("STUB_TSHARK_MODE", "detail")
	w, body := doJSON(t, srv.Handler(), http.MethodGet, "/api/captures/"+cap.ID+"/packets/1/detail", "")
	if w.Code != http.StatusOK {
		t.Fatalf("detail = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(body["tree"].(string), "TCP") || !strings.Contains(body["hex"].(string), "0000") {
		t.Fatalf("detail body = %+v", body)
	}
	t.Setenv("STUB_TSHARK_MODE", "stats")
	w2, body2 := doJSON(t, srv.Handler(), http.MethodGet, "/api/captures/"+cap.ID+"/stats?type=conv", "")
	if w2.Code != http.StatusOK || !strings.Contains(body2["text"].(string), "Conversations") {
		t.Fatalf("stats = %d %+v", w2.Code, body2)
	}
	w3, body3 := doJSON(t, srv.Handler(), http.MethodGet, "/api/captures/"+cap.ID+"/stats?type=nope", "")
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("bad stats type = %d %+v", w3.Code, body3)
	}
	t.Setenv("STUB_TSHARK_MODE", "export")
	req := httptest.NewRequest(http.MethodGet, "/api/captures/"+cap.ID+"/export?format=pcapng", nil)
	ew := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ew, req)
	if ew.Code != http.StatusOK || ew.Body.Len() == 0 {
		t.Fatalf("export = %d len=%d", ew.Code, ew.Body.Len())
	}
	if !strings.Contains(ew.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("export disposition = %q", ew.Header().Get("Content-Disposition"))
	}
}

// TestPacketsFilter 验证包列表与显示过滤器查询。
func TestPacketsFilter(t *testing.T) {
	srv, _ := newTestServer(t, true)
	cap := &Capture{ID: "c-p", Config: CaptureConfig{Interface: "lo"}, State: CaptureStateStopped,
		Dir: t.TempDir(), stoppedCh: make(chan struct{}), fileStates: map[string]*fileParseState{}}
	_ = os.WriteFile(filepath.Join(cap.Dir, "capture.pcapng"), []byte("data"), 0o600)
	t.Setenv("STUB_TSHARK_MODE", "fields")
	srv.mgr.mu.Lock()
	srv.mgr.captures[cap.ID] = cap
	srv.mgr.order = append(srv.mgr.order, cap.ID)
	srv.mgr.mu.Unlock()
	srv.mgr.parseOnce(cap)
	rows, total, parsed, err := srv.mgr.getPackets(cap, "", 0, 10)
	if err != nil || total != 2 || parsed != 2 || len(rows) != 2 {
		t.Fatalf("packets = %+v total=%d parsed=%d err=%v", rows, total, parsed, err)
	}
	if rows[0].Protocol != "TCP" || rows[1].Protocol != "UDP" || rows[0].Source != "10.0.0.1:12345" {
		t.Fatalf("rows = %+v", rows)
	}
	t.Setenv("STUB_TSHARK_MODE", "filtered")
	frows, ftotal, _, err := srv.mgr.getPackets(cap, "tcp", 0, 10)
	if err != nil || ftotal != 1 || len(frows) != 1 || frows[0].Protocol != "TCP" {
		t.Fatalf("filtered = %+v err=%v", frows, err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

// TestDeleteCapture 验证 DELETE /api/captures/{id}：删除内存会话与采集目录，
// 不存在时返回 404 NOT_FOUND；已停止/导入会话都能删除。
func TestDeleteCapture(t *testing.T) {
	srv, _ := newTestServer(t, true)
	cap, err := srv.mgr.importFile("sample.pcap", strings.NewReader("pcapdata"))
	if err != nil {
		t.Fatal(err)
	}
	// 目录与文件存在。
	if _, err := os.Stat(cap.Dir); err != nil {
		t.Fatalf("capture dir missing before delete: %v", err)
	}
	w, _ := doJSON(t, srv.Handler(), http.MethodDelete, "/api/captures/"+cap.ID, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, ok := srv.mgr.get(cap.ID); ok {
		t.Fatalf("capture still in manager after delete")
	}
	if _, err := os.Stat(cap.Dir); !os.IsNotExist(err) {
		t.Fatalf("capture dir still exists after delete: %v", err)
	}
	// 再删一次/删不存在：404 NOT_FOUND。
	w2, body2 := doJSON(t, srv.Handler(), http.MethodDelete, "/api/captures/"+cap.ID, "")
	if w2.Code != http.StatusNotFound {
		t.Fatalf("delete missing = %d %+v", w2.Code, body2)
	}
	if errObj, _ := body2["error"].(map[string]any); errObj["code"] != "NOT_FOUND" {
		t.Fatalf("error code = %+v", body2)
	}
	// 删除后 list 不再包含该会话。
	_, listBody := doJSON(t, srv.Handler(), http.MethodGet, "/api/captures", "")
	if caps, _ := listBody["captures"].([]any); len(caps) != 0 {
		t.Fatalf("list after delete = %+v", listBody)
	}
}

// TestDeleteRunningCapture 验证运行中的会话可删除：先停止 dumpcap、等解析循环退出，
// 再删除目录，不残留目录。
func TestDeleteRunningCapture(t *testing.T) {
	srv, _ := newTestServer(t, true)
	w, body := doJSON(t, srv.Handler(), http.MethodPost, "/api/captures", `{"interface":"lo"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("start = %d %s", w.Code, w.Body.String())
	}
	id, _ := body["captureId"].(string)
	c, _ := srv.mgr.get(id)
	dir := c.Dir
	wd, _ := doJSON(t, srv.Handler(), http.MethodDelete, "/api/captures/"+id, "")
	if wd.Code != http.StatusNoContent {
		t.Fatalf("delete running = %d %s", wd.Code, wd.Body.String())
	}
	if _, ok := srv.mgr.get(id); ok {
		t.Fatalf("running capture still in manager")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("running capture dir still exists: %v", err)
	}
}

// TestLoadHistoryCaptures 验证重启后扫描 captures/ 遗留目录：作为历史会话列出、
// 编号顺延不重号、首次查看包列表触发惰性解析、可删除。
func TestLoadHistoryCaptures(t *testing.T) {
	srv, _ := newTestServer(t, true)
	// 在数据目录 captures/ 下预先放两个遗留目录（模拟上次运行留下的采集文件）。
	capturesRoot := filepath.Join(srv.mgr.dataDir, "captures")
	for _, id := range []string{"c-001", "c-003"} {
		dir := filepath.Join(capturesRoot, id)
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(filepath.Join(dir, "capture_00001_20261230.pcapng"), []byte("stub pcapng"), 0o600)
	}
	// 模拟服务重启：用同一数据目录重新创建会话管理器并扫描历史。
	mgr2 := newCaptureManager(srv.rt, srv.mgr.dataDir)
	list := mgr2.list()
	if len(list) != 2 || list[0].ID != "c-001" || list[1].ID != "c-003" {
		t.Fatalf("history list = %+v", list)
	}
	if !list[0].History || !list[1].History {
		t.Fatalf("history flag not set: %+v", list)
	}
	if mgr2.nextID != 3 {
		t.Fatalf("nextID = %d, want 3 (avoid reusing history ids)", mgr2.nextID)
	}
	sum := mgr2.summary(list[0])
	if sum.State != CaptureStateStopped || !sum.History || sum.Title != "历史会话" || sum.Files != 1 {
		t.Fatalf("history summary = %+v", sum)
	}
	// 历史会话查看包列表：首次触发惰性解析（桩 tshark 返回 2 包），再次查询不重复解析。
	t.Setenv("STUB_TSHARK_MODE", "fields")
	rows, total, _, err := mgr2.getPackets(list[0], "", 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("history packets = %+v total=%d err=%v", rows, total, err)
	}
	rows2, total2, _, _ := mgr2.getPackets(list[0], "", 0, 10)
	if total2 != 2 || len(rows2) != 2 {
		t.Fatalf("history second query = %+v total=%d", rows2, total2)
	}
	// 删除历史会话：目录与文件被删除，且列表只剩另一个历史会话。
	if err := mgr2.remove(list[0].ID); err != nil {
		t.Fatalf("remove history = %v", err)
	}
	if _, err := os.Stat(filepath.Join(capturesRoot, "c-001")); !os.IsNotExist(err) {
		t.Fatalf("history dir still exists after remove: %v", err)
	}
	if rest := mgr2.list(); len(rest) != 1 || rest[0].ID != "c-003" {
		t.Fatalf("history list after remove = %+v", rest)
	}
	// 新会话编号从 4 开始（不覆盖历史目录 c-003）。
	newCap, err := mgr2.importFile("new.pcap", strings.NewReader("pcap"))
	if err != nil {
		t.Fatalf("import after history load = %v", err)
	}
	if newCap.ID != "c-004" {
		t.Fatalf("new capture id = %s, want c-004", newCap.ID)
	}
	// 清理 continue 的另一个历史目录，避免与 t.TempDir 清理顺序冲突。
	_ = os.RemoveAll(filepath.Join(capturesRoot, "c-003"))
}

// TestRingOverwrittenDetection 验证环形文件覆盖判据：文件名序号最小值 > 1（最旧文件已被删）
// 或序号最大值 > ringFiles（写满 N 个后出现第 N+1 个）判定为已覆盖；单文件/导入文件不误判。
func TestRingOverwrittenDetection(t *testing.T) {
	cases := []struct {
		name      string
		files     []string
		ringFiles int
		want      bool
	}{
		{"单文件不覆盖", []string{"/x/capture.pcapng"}, 4, false},
		{"导入文件不覆盖", []string{"/x/capture.pcap"}, 4, false},
		{"未写满不覆盖", []string{"/x/capture_00001_20261231.pcapng", "/x/capture_00002_20261231.pcapng"}, 4, false},
		{"恰好写满不覆盖", []string{"/x/capture_00001_a.pcapng", "/x/capture_00002_a.pcapng", "/x/capture_00003_a.pcapng", "/x/capture_00004_a.pcapng"}, 4, false},
		{"出现第 N+1 个文件已覆盖", []string{"/x/capture_00001_a.pcapng", "/x/capture_00002_a.pcapng", "/x/capture_00003_a.pcapng", "/x/capture_00004_a.pcapng", "/x/capture_00005_a.pcapng"}, 4, true},
		{"最旧文件已被删除（最小序号>1）", []string{"/x/capture_00002_a.pcapng", "/x/capture_00003_a.pcapng"}, 4, true},
		{"历史会话无配置按文件名序列判断", []string{"/x/capture_00002_a.pcapng"}, 0, true},
		{"历史会话单文件不误判", []string{"/x/capture_00001_a.pcapng"}, 0, false},
	}
	for _, tc := range cases {
		if got := ringOverwritten(tc.files, tc.ringFiles); got != tc.want {
			t.Fatalf("%s: ringOverwritten=%v want %v", tc.name, got, tc.want)
		}
	}
	// 非环形命名文件被忽略，不产生误判。
	if got := ringOverwritten([]string{"/x/capture.pcap"}, 1); got {
		t.Fatalf("capture.pcap should not be treated as ring overwritten")
	}
}

// TestSummaryRingOverwritten 验证会话摘要通过接口下发 ringOverwritten 标记：
// 环形文件出现第 N+1 个（模拟 dumpcap files:N 覆盖）时为 true，普通单文件会话为 false。
func TestSummaryRingOverwritten(t *testing.T) {
	srv, _ := newTestServer(t, true)
	cap := &Capture{ID: "c-ring", Config: CaptureConfig{Interface: "lo", RingFiles: 4}, State: CaptureStateStopped,
		Dir: t.TempDir(), stoppedCh: make(chan struct{})}
	for _, n := range []string{"00001", "00002", "00003", "00004", "00005"} {
		_ = os.WriteFile(filepath.Join(cap.Dir, "capture_"+n+"_20261231.pcapng"), []byte("x"), 0o600)
	}
	srv.mgr.mu.Lock()
	srv.mgr.captures[cap.ID] = cap
	srv.mgr.order = append(srv.mgr.order, cap.ID)
	srv.mgr.mu.Unlock()
	sum := srv.mgr.summary(cap)
	if !sum.RingOverwritten {
		t.Fatalf("summary ringOverwritten = false, want true for 5 ring files with ringFiles=4")
	}
	// 接口 GET /api/captures/{id} 返回相同标记。
	w, body := doJSON(t, srv.Handler(), http.MethodGet, "/api/captures/"+cap.ID, "")
	if w.Code != http.StatusOK || body["ringOverwritten"] != true {
		t.Fatalf("api summary = %d %+v", w.Code, body)
	}
}
