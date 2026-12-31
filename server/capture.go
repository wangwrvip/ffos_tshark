package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// CaptureConfig 是一次抓包会话的配置。JSON 字段与前端提交一致。
type CaptureConfig struct {
	Interface      string `json:"interface"`      // 抓包接口名或 "any"（必填）
	Filter         string `json:"filter"`         // BPF 捕获过滤（-f），可为空
	Snaplen        int    `json:"snaplen"`        // 抓包长度（-s），0 表示完整报文
	Promisc        bool   `json:"promisc"`        // 混杂模式；false 时传 -p 关闭
	BufferMiB      int    `json:"bufferMiB"`      // 采集缓冲（-B），默认 16
	RingFilesizeMB int    `json:"ringFilesizeMB"` // 单个环形文件上限（MB），默认 64
	RingFiles      int    `json:"ringFiles"`      // 环形文件个数，默认 4
	Duration       int    `json:"duration"`       // 自动停止秒数（-a duration:N），0 不限
	MaxPackets     int    `json:"maxPackets"`     // 自动停止包数（-a packets:N），0 不限
}

// CaptureState 表示会话状态。
const (
	CaptureStateRunning = "running"
	CaptureStateStopped = "stopped"
	CaptureStateFailed  = "failed"
)

// PacketRow 是包列表的一行（来自 tshark -T fields 的字段输出）。
type PacketRow struct {
	Number    int    `json:"number"`
	Time      string `json:"time"`      // 相对时间（秒，6 位小数）
	Source    string `json:"source"`    // _ws.col.Source（源地址:端口）
	Dest      string `json:"dest"`      // _ws.col.Destination
	Protocol  string `json:"protocol"`  // _ws.col.Protocol
	Info      string `json:"info"`      // _ws.col.Info
	Length    int    `json:"length"`    // frame.len
	Protocols string `json:"protocols"` // frame.protocols（协议层级路径）
}

// Capture 是一个抓包会话，持有子进程、环形文件与增量解析结果。
type Capture struct {
	ID        string
	Config    CaptureConfig
	State     string
	Dir       string // 采集目录（$FFOS_APP_DATA_DIR/captures/<id>/）
	History   bool   // 历史会话：服务重启时从 captures/ 扫描恢复，首次查看包列表时惰性解析
	Received  int64  // 抓包结束时 dumpcap 汇总行解析的 Received（累计）
	Dropped   int64  // 抓包结束时 dumpcap 汇总行解析的 Dropped（累计）
	StartedAt time.Time
	StoppedAt time.Time

	mu            sync.Mutex
	parseMu       sync.Mutex // 串行化 parseOnce（后台解析与历史会话惰性解析互斥）
	cmd           *exec.Cmd
	packets       []PacketRow                // 增量解析得到的完整包（按序号递增）
	lastPacket    int                        // 已解析到的最后帧号
	fileStates    map[string]*fileParseState // 各采集文件的增量解析进度
	lastErr       string
	removing      bool // 正在删除：parseOnce 直接返回，避免与目录删除竞争
	historyParsed bool // 历史会话是否已触发过惰性解析
	stoppedCh     chan struct{}
	parseDone     chan struct{} // 后台增量解析循环结束信号（无循环的会话创建时即关闭）
	statsCh       chan string   // dumpcap stdout 进度行（当前不传 -S，仅兼容解析统计行）
}

// captureManager 管理全部抓包会话（内存态；启动时扫描 captures/ 下的历史目录登记为历史会话）。
type captureManager struct {
	rt        *Runtime
	dataDir   string
	mu        sync.Mutex
	captures  map[string]*Capture
	order     []string
	nextID    int
	onChanged func() // 状态变化回调（SSE 推送给已连接客户端）；可为 nil
}

// historyDirRe 匹配 captures/ 下由本服务创建的会话目录名（c-NNN）。
var historyDirRe = regexp.MustCompile(`^c-(\d+)$`)

// newCaptureManager 创建会话管理器，并扫描 captures/ 下重启遗留的目录作为历史会话。
func newCaptureManager(rt *Runtime, dataDir string) *captureManager {
	m := &captureManager{rt: rt, dataDir: dataDir, captures: map[string]*Capture{}}
	m.loadHistory()
	return m
}

// loadHistory 扫描 $FFOS_APP_DATA_DIR/captures/ 下的 c-NNN 目录，登记为历史会话
// （只读元信息、状态 stopped、History=true，不还原接口/过滤/丢包统计）；同时把
// nextID 推到现有最大编号，避免重启后新会话与遗留目录重号。目录不存在时静默跳过。
func (m *captureManager) loadHistory() {
	root := filepath.Join(m.dataDir, "captures")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	type historyItem struct {
		num int
		id  string
		dir string
		mod time.Time
	}
	var found []historyItem
	maxNum := m.nextID
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		match := historyDirRe.FindStringSubmatch(e.Name())
		if match == nil {
			continue
		}
		n, err := strconv.Atoi(match[1])
		if err != nil {
			continue
		}
		mod := time.Now()
		if info, err := e.Info(); err == nil {
			mod = info.ModTime()
		}
		found = append(found, historyItem{num: n, id: e.Name(), dir: filepath.Join(root, e.Name()), mod: mod})
		if n > maxNum {
			maxNum = n
		}
	}
	// 按编号数值升序登记，保证界面会话列表顺序与创建顺序一致。
	sort.Slice(found, func(i, j int) bool { return found[i].num < found[j].num })
	for _, it := range found {
		if _, exists := m.captures[it.id]; exists {
			continue
		}
		// 历史会话没有运行中的进程与解析循环：stoppedCh/parseDone 创建即关闭，
		// 使 stop()/remove() 的等待逻辑与普通已停止会话行为一致。
		stoppedCh := make(chan struct{})
		close(stoppedCh)
		parseDone := make(chan struct{})
		close(parseDone)
		cap := &Capture{
			ID:        it.id,
			State:     CaptureStateStopped,
			Dir:       it.dir,
			History:   true,
			StartedAt: it.mod,
			stoppedCh: stoppedCh,
			parseDone: parseDone,
		}
		m.captures[it.id] = cap
		m.order = append(m.order, it.id)
	}
	m.nextID = maxNum
}

// normalizeConfig 校验并填充默认值；返回错误时由调用方返回 INVALID_REQUEST。
func normalizeConfig(cfg *CaptureConfig) error {
	cfg.Interface = strings.TrimSpace(cfg.Interface)
	if cfg.Interface == "" {
		return fmt.Errorf("抓包接口不能为空")
	}
	if len(cfg.Interface) > 64 || strings.ContainsAny(cfg.Interface, " \t\n\r") {
		return fmt.Errorf("抓包接口名非法")
	}
	cfg.Filter = strings.TrimSpace(cfg.Filter)
	if len(cfg.Filter) > 4096 {
		return fmt.Errorf("捕获过滤过长")
	}
	if cfg.Snaplen < 0 || cfg.Snaplen > 262144 {
		return fmt.Errorf("抓包长度非法（0..262144）")
	}
	if cfg.BufferMiB <= 0 {
		cfg.BufferMiB = 16
	}
	if cfg.BufferMiB > 1024 {
		return fmt.Errorf("采集缓冲非法（1..1024 MiB）")
	}
	if cfg.RingFilesizeMB <= 0 {
		cfg.RingFilesizeMB = 64
	}
	if cfg.RingFilesizeMB > 4096 {
		return fmt.Errorf("单文件上限非法（1..4096 MB）")
	}
	if cfg.RingFiles <= 0 {
		cfg.RingFiles = 4
	}
	if cfg.RingFiles > 64 {
		return fmt.Errorf("环形文件数非法（1..64）")
	}
	if cfg.Duration < 0 {
		return fmt.Errorf("自动停止时长非法")
	}
	if cfg.MaxPackets < 0 {
		return fmt.Errorf("包数上限非法")
	}
	return nil
}

// start 启动一次抓包：校验 BPF 过滤器（用 dumpcap -d -f 编译检查）、创建采集目录、
// 启动 dumpcap 子进程并读取 -S 统计。返回 Capture 或错误。
func (m *captureManager) start(cfg CaptureConfig) (*Capture, error) {
	if !m.rt.Available() {
		return nil, errRuntimeUnavailable
	}
	if err := normalizeConfig(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidRequest, err)
	}
	if cfg.Filter != "" {
		if err := m.validateBPFFilter(cfg.Filter); err != nil {
			return nil, fmt.Errorf("%w: %v", errInvalidFilter, err)
		}
	}
	if err := m.rt.EnsureTmpDir(); err != nil {
		return nil, fmt.Errorf("%w: %v", errCaptureStartFailed, err)
	}
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("c-%03d", m.nextID)
	m.mu.Unlock()

	dir := filepath.Join(m.dataDir, "captures", id)
	// 记录目录是否在本会话创建前已存在：启动失败时只清理本次新建的目录，
	// 避免残留空目录被下次启动扫描成历史会话。
	_, statErr := os.Stat(dir)
	dirPreexisting := statErr == nil
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: %v", errCaptureStartFailed, err)
	}
	// cleanupDir 清理本次启动失败时新建的采集目录（已存在目录不动）。
	cleanupDir := func() {
		if !dirPreexisting {
			_ = os.RemoveAll(dir)
		}
	}
	// dumpcap 以 root 启动后丢弃 capabilities（无 CAP_DAC_OVERRIDE），若数据目录被
	// ffos 重装时 chown 给专用用户，则 root 仅命中 group=root 位；逐级补 group/other
	// 的 x 位，保证 dumpcap 能进入 captures/<id>/ 写入 -w 文件。
	for _, p := range []string{m.dataDir, filepath.Join(m.dataDir, "captures"), dir} {
		if err := ensureTraversableX(p); err != nil {
			cleanupDir()
			return nil, fmt.Errorf("%w: %v", errCaptureStartFailed, err)
		}
	}
	cap := &Capture{
		ID:        id,
		Config:    cfg,
		State:     CaptureStateRunning,
		Dir:       dir,
		StartedAt: time.Now(),
		stoppedCh: make(chan struct{}),
		parseDone: make(chan struct{}),
		statsCh:   make(chan string, 64),
	}

	// 采集文件名：dumpcap 环形模式使用固定前缀+序号（capture_00001_*.pcapng）。
	outPattern := filepath.Join(dir, "capture.pcapng")
	// 注意：dumpcap 的 -S（每秒统计）是 run_once 选项，与 -b 环形多文件互斥
	// （源码 run_once_args==1 且 multi_files_on -> 报错 "Ring buffer requested, but a
	// capture isn't being done." 并退出，不抓包）；因此不能传 -S。丢包统计改为在
	// 进程结束时解析 dumpcap 输出的汇总行（见 applySummaryLine）。
	args := []string{"-i", cfg.Interface, "-w", outPattern}
	if cfg.Filter != "" {
		args = append(args, "-f", cfg.Filter)
	}
	if cfg.Snaplen > 0 {
		args = append(args, "-s", strconv.Itoa(cfg.Snaplen))
	}
	if !cfg.Promisc {
		args = append(args, "-p")
	}
	args = append(args, "-B", strconv.Itoa(cfg.BufferMiB))
	// 环形文件：单文件上限 + 文件数（dumpcap -b 参数单位为 kB）。
	args = append(args, "-b", fmt.Sprintf("filesize:%d", cfg.RingFilesizeMB*1024), "-b", fmt.Sprintf("files:%d", cfg.RingFiles))
	if cfg.Duration > 0 {
		args = append(args, "-a", fmt.Sprintf("duration:%d", cfg.Duration))
	}
	if cfg.MaxPackets > 0 {
		args = append(args, "-a", fmt.Sprintf("packets:%d", cfg.MaxPackets))
	}
	// 显式禁用 -Z 降权（root 运行时无需；不同版本参数兼容由 -Z "" 不传解决）。
	cmd := m.rt.command(context.Background(), m.rt.Dumpcap, args...)
	cmd.Dir = dir
	// 仅接收 stdout；stderr 内容收集到缓冲区：用于错误记录与退出时的丢包汇总解析。
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cleanupDir()
		return nil, fmt.Errorf("%w: %v", errCaptureStartFailed, err)
	}
	if err := cmd.Start(); err != nil {
		cleanupDir()
		return nil, fmt.Errorf("%w: %v", errCaptureStartFailed, err)
	}
	cap.cmd = cmd

	// 读取 stdout（dumpcap 抓包进度行如 "Packets: 13" / "File: ..."；4.2.2 无 -S 时仅进度）。
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			select {
			case cap.statsCh <- line:
			default:
			}
		}
	}()

	// 等待子进程退出：更新状态并停掉后续解析；随后解析 stderr 里的丢包汇总。
	go func() {
		err := cmd.Wait()
		cap.mu.Lock()
		if cap.State == CaptureStateRunning {
			if err != nil && !isSignalExit(err) {
				cap.State = CaptureStateFailed
				cap.lastErr = strings.TrimSpace(stderrBuf.String())
			} else {
				cap.State = CaptureStateStopped
			}
		}
		cap.StoppedAt = time.Now()
		cap.mu.Unlock()
		// 抓包结束时 dumpcap 输出：
		//   Packets received/dropped on interface 'lo': 43/0 (pcap:0/dumpcap:0/...)
		// 从中更新 Received/Dropped（每秒实时统计不可用，因 -S 与 -b 互斥）。
		applySummaryLines(cap, stderrBuf.String())
		close(cap.stoppedCh)
		if m.onChanged != nil {
			m.onChanged()
		}
	}()

	// 统计行解析并更新累计值。
	go func() {
		for {
			select {
			case line := <-cap.statsCh:
				m.applyStatsLine(cap, line)
			case <-cap.stoppedCh:
				// 排空剩余统计行（非阻塞）。
				for {
					select {
					case line := <-cap.statsCh:
						m.applyStatsLine(cap, line)
					default:
						return
					}
				}
			}
		}
	}()

	m.mu.Lock()
	m.captures[id] = cap
	m.order = append(m.order, id)
	m.mu.Unlock()

	// 后台增量解析器：每 500ms 读取已写入的完整包（不阻塞 dumpcap）。
	go m.parseLoop(cap)

	if m.onChanged != nil {
		m.onChanged()
	}
	return cap, nil
}

// isSignalExit 判断子进程是否被信号终止（我们主动 SIGTERM 停止时属正常停止）。
func isSignalExit(err error) bool {
	var ee *exec.ExitError
	if err == nil {
		return false
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	if !ok {
		return false
	}
	return ws.Signaled()
}

// statsLineRe 匹配 dumpcap -S -M 输出行（历史遗留格式）：字段以制表符分隔，第 2、3 列为 Received/Dropped。
// 例：`enp2s0\t\t\t0\t192.168.50.33\tnetwork\t` 或 `lo\t100\t3`。
var statsLineRe = regexp.MustCompile(`^(.+?)[\t ]+(\d+)[\t ]+(\d+)`)

// summaryLineRe 匹配 dumpcap 结束汇总行：
// "Packets received/dropped on interface 'lo': 43/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)"。
// 该行在 dumpcap 退出时输出（-a 自动停止或 SIGTERM），用于更新会话 Received/Dropped。
var summaryLineRe = regexp.MustCompile(`received/dropped on interface '[^']*':\s*(\d+)/(\d+)`)

// applySummaryLines 从 dumpcap stderr 中解析丢包汇总行并更新会话统计。
// 说明：dumpcap 4.2.2 的 -S（每秒统计）是 run_once 选项，与 -b 环形文件互斥，
// 抓包期间无法每秒取统计；因此只能取退出时的汇总值（Received/Dropped）。
func applySummaryLines(cap *Capture, stderr string) {
	m := summaryLineRe.FindAllStringSubmatch(stderr, -1)
	if len(m) == 0 {
		return
	}
	var recv, drop int64
	for _, sm := range m {
		r, err1 := strconv.ParseInt(sm[1], 10, 64)
		d, err2 := strconv.ParseInt(sm[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		recv += r
		drop += d
	}
	cap.mu.Lock()
	if recv > cap.Received {
		cap.Received = recv
	}
	if drop > cap.Dropped {
		cap.Dropped = drop
	}
	cap.mu.Unlock()
}

// applyStatsLine 兼容解析一行 dumpcap 统计输出并累加（当前抓包不传 -S，改用退出汇总行
// applySummaryLines；本函数仅保留对历史/pcap 进度行的防御性解析，不依赖其输出）。
// dumpcap -S 会每秒输出一次累计值（按接口），这里取全接口累计最大值。
func (m *captureManager) applyStatsLine(cap *Capture, line string) {
	// 机器可读模式字段：<iface>\t<received>\t<dropped>（也可能带额外列）。
	fields := strings.Split(line, "\t")
	if len(fields) >= 3 {
		recv, err1 := strconv.ParseInt(strings.TrimSpace(fields[len(fields)-2]), 10, 64)
		drop, err2 := strconv.ParseInt(strings.TrimSpace(fields[len(fields)-1]), 10, 64)
		// 有些版本首列后带空列；优先按最后两列读取（Received/Dropped 在末尾）。
		if err1 == nil && err2 == nil {
			cap.mu.Lock()
			if recv > cap.Received {
				cap.Received = recv
			}
			if drop > cap.Dropped {
				cap.Dropped = drop
			}
			cap.mu.Unlock()
			return
		}
	}
	// 回退：正则从行中取前两个数字。
	match := statsLineRe.FindStringSubmatch(line)
	if match == nil {
		return
	}
	recv, err1 := strconv.ParseInt(match[2], 10, 64)
	drop, err2 := strconv.ParseInt(match[3], 10, 64)
	if err1 != nil || err2 != nil {
		return
	}
	cap.mu.Lock()
	if recv > cap.Received {
		cap.Received = recv
	}
	if drop > cap.Dropped {
		cap.Dropped = drop
	}
	cap.mu.Unlock()
}

// validateBPFFilter 用 dumpcap -d -f 编译检查 BPF 过滤表达式。
// dumpcap -d 输出 BPF 程序；语法非法时输出以 "can't parse filter expression" 开头并退出非零。
func (m *captureManager) validateBPFFilter(filter string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := m.rt.command(ctx, m.rt.Dumpcap, "-d", "-f", filter)
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	// dumpcap -d 在无抓包权限时也可能继续输出 BPF 程序；只要 stderr/out 没有解析失败即视为合法。
	combined := strings.ToLower(out.String() + "\n" + errBuf.String())
	if strings.Contains(combined, "can't parse filter expression") ||
		strings.Contains(combined, "syntax error") ||
		strings.Contains(combined, "invalid capture filter") ||
		strings.Contains(combined, "isn't a valid capture filter") ||
		strings.Contains(combined, "invalid filter") {
		return fmt.Errorf("捕获过滤器非法：%s", filter)
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 0 {
			return nil
		}
		// 非语法错误（权限等）不判定为过滤器非法，允许继续（root 运行时正常）。
	}
	return nil
}

// stop 停止会话（SIGTERM 并等待退出）。已停止直接返回。
func (m *captureManager) stop(cap *Capture) error {
	cap.mu.Lock()
	if cap.State != CaptureStateRunning || cap.cmd == nil || cap.cmd.Process == nil {
		cap.mu.Unlock()
		return nil
	}
	proc := cap.cmd.Process
	cap.mu.Unlock()
	_ = proc.Signal(syscall.SIGTERM)
	select {
	case <-cap.stoppedCh:
	case <-time.After(5 * time.Second):
		_ = proc.Kill()
		<-cap.stoppedCh
	}
	if m.onChanged != nil {
		m.onChanged()
	}
	return nil
}

// remove 停止并删除会话及其采集文件（内存会话与历史会话都适用）。
// 删除顺序：先打 removing 标记（让后台解析循环/惰性解析不再访问目录），停止 dumpcap
// 并等待其退出，等后台解析循环结束，再抢 parseMu 等惰性解析结束，最后删除采集目录。
func (m *captureManager) remove(id string) error {
	m.mu.Lock()
	cap, ok := m.captures[id]
	if !ok {
		m.mu.Unlock()
		return errNotFound
	}
	// 先打上 removing 标记（在会话锁内），让后台解析循环停止后不再做最终解析，
	// 并让 parseOnce/惰性解析在进入时直接返回。
	cap.mu.Lock()
	cap.removing = true
	cap.mu.Unlock()
	delete(m.captures, id)
	for i, oid := range m.order {
		if oid == id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	_ = m.stop(cap)
	// 等后台解析循环退出（仅运行中的实时会话会真正阻塞；已停止/历史会话的 parseDone 已关闭）。
	// 单测里手工构造的 Capture 可能未初始化 parseDone，此时无需等待。
	if cap.parseDone != nil {
		<-cap.parseDone
	}
	// 历史会话的惰性解析（ensureHistoryParsed）不经过 parseLoop，可能仍在 parseOnce 中；
	// 抢一次 parseMu 等待其结束（parseOnce 开头已检查 removing 并提前返回）。
	cap.parseMu.Lock()
	cap.parseMu.Unlock()
	err := os.RemoveAll(cap.Dir)
	if m.onChanged != nil {
		m.onChanged()
	}
	if err != nil {
		return fmt.Errorf("%w: 删除采集目录失败：%v", errUpstream, err)
	}
	return nil
}

// get 按 id 取会话。
func (m *captureManager) get(id string) (*Capture, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.captures[id]
	return c, ok
}

// list 返回会话快照（按创建顺序）。
func (m *captureManager) list() []*Capture {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Capture, 0, len(m.order))
	for _, id := range m.order {
		if c, ok := m.captures[id]; ok {
			out = append(out, c)
		}
	}
	return out
}

// captureFiles 返回会话目录内当前抓包文件（按名字排序）。
func (m *captureManager) captureFiles(cap *Capture) []string {
	entries, err := os.ReadDir(cap.Dir)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "capture") && (strings.HasSuffix(name, ".pcapng") || strings.HasSuffix(name, ".pcap")) {
			files = append(files, filepath.Join(cap.Dir, name))
		}
	}
	sort.Strings(files)
	return files
}

// ringFileSeqRe 匹配 dumpcap 环形采集文件名中的序号：capture_00001_<时间戳>.pcapng。
// 环形模式下 dumpcap 写满一个文件后递增序号新建下一个，超过 files:N 时删除最旧文件，
// 因此文件序号连续单调递增；序号最小值大于 1 或最大值超过 ringFiles 即说明最旧文件已被覆盖。
var ringFileSeqRe = regexp.MustCompile(`^capture_(\d+)(?:_|\.)`)

// ringFileSeqs 从采集文件路径中提取 dumpcap 环形序号（非符合命名模式的文件忽略）。
// 参数 files 为 captureFiles 返回的完整路径列表；返回按出现顺序解析出的序号切片。
func ringFileSeqs(files []string) []int {
	var seqs []int
	for _, f := range files {
		m := ringFileSeqRe.FindStringSubmatch(filepath.Base(f))
		if m == nil {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil {
			seqs = append(seqs, n)
		}
	}
	return seqs
}

// ringOverwritten 判断环形采集是否已经发生覆盖（最早数据可能已丢失）。
// 判据（与 dumpcap -b files:N 的“写满 N 个后删除最旧文件继续递增序号”行为一致）：
//   - 文件序号最小值 > 1（最旧文件已被删除，如 captures 目录里只剩 capture_00002..）；
//   - 已知 ringFiles（>0）且最大序号 > ringFiles（第 N+1 个文件出现后已有文件被覆盖）；
//
// 无序号文件（如导入的 capture.pcap、单文件 capture.pcapng）不会误判为覆盖。
// 参数 files 为当前采集文件列表，ringFiles 为该会话配置的环形文件数（历史会话为 0）。
func ringOverwritten(files []string, ringFiles int) bool {
	seqs := ringFileSeqs(files)
	if len(seqs) == 0 {
		return false
	}
	minSeq, maxSeq := seqs[0], seqs[0]
	for _, n := range seqs[1:] {
		if n < minSeq {
			minSeq = n
		}
		if n > maxSeq {
			maxSeq = n
		}
	}
	if minSeq > 1 {
		return true
	}
	return ringFiles > 0 && maxSeq > ringFiles
}

// dirSize 统计会话目录内抓包文件总字节数。
func (m *captureManager) dirSize(cap *Capture) int64 {
	var total int64
	for _, f := range m.captureFiles(cap) {
		if st, err := os.Stat(f); err == nil {
			total += st.Size()
		}
	}
	return total
}

// snapshot 返回会话的只读摘要（供 API/列表使用）。
type CaptureSummary struct {
	ID              string        `json:"id"`
	Title           string        `json:"title"`
	Interface       string        `json:"interface"`
	Filter          string        `json:"filter"`
	State           string        `json:"state"`
	History         bool          `json:"history,omitempty"`
	Received        int64         `json:"received"`
	Dropped         int64         `json:"dropped"`
	Packets         int           `json:"packets"`
	Files           int           `json:"files"`
	SizeBytes       int64         `json:"sizeBytes"`
	StartedAt       string        `json:"startedAt"`
	StoppedAt       string        `json:"stoppedAt,omitempty"`
	Error           string        `json:"error,omitempty"`
	Config          CaptureConfig `json:"config"`
	ParseThrough    int           `json:"parsedThroughPacket"`
	RingOverwritten bool          `json:"ringOverwritten"`
}

// summary 生成会话摘要（加锁读取字段）。
func (m *captureManager) summary(cap *Capture) CaptureSummary {
	cap.mu.Lock()
	defer cap.mu.Unlock()
	files := m.captureFiles(cap)
	title := cap.Config.Interface
	if cap.History {
		// 历史会话只保留目录与文件，界面用固定标题标识来源（接口/过滤不在重启后还原）。
		title = "历史会话"
	}
	s := CaptureSummary{
		ID:              cap.ID,
		Title:           title,
		Interface:       cap.Config.Interface,
		Filter:          cap.Config.Filter,
		State:           cap.State,
		History:         cap.History,
		Received:        cap.Received,
		Dropped:         cap.Dropped,
		Packets:         len(cap.packets),
		Files:           len(files),
		SizeBytes:       m.dirSize(cap),
		StartedAt:       cap.StartedAt.Format(time.RFC3339),
		Config:          cap.Config,
		ParseThrough:    cap.lastPacket,
		Error:           cap.lastErr,
		RingOverwritten: ringOverwritten(files, cap.Config.RingFiles),
	}
	if !cap.StoppedAt.IsZero() {
		s.StoppedAt = cap.StoppedAt.Format(time.RFC3339)
	}
	return s
}

// stopAll 在服务退出时停止所有运行中会话。
func (m *captureManager) stopAll() {
	for _, cap := range m.list() {
		_ = m.stop(cap)
	}
}

// cleanupTemp 清理运行时临时目录。
func (m *captureManager) cleanupTemp() {
	_ = os.RemoveAll(filepath.Join(m.dataDir, "tmp"))
}
