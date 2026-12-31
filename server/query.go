package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// fieldsIndex 缓存 tshark -G fields / -G protocols 的字段与协议名列表（延迟构建）。
type fieldsIndex struct {
	rt     *Runtime
	once   sync.Once
	fields []string
	protos []string
	err    string
}

// build 在首次请求时生成索引（-G fields 输出约 20 MB，耗时 <1s，结果缓存在内存）。
func (fi *fieldsIndex) build() {
	fi.once.Do(func() {
		if !fi.rt.Available() {
			fi.err = "tshark 运行时不可用"
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, _, _ := fi.rt.runTshark(ctx, "-G", "fields")
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) < 3 {
				continue
			}
			// 行格式：类型\t描述\t字段名\t类型\t协议\t...（字段名固定在第 3 列，索引 2）
			kind := parts[0]
			if kind != "F" {
				continue
			}
			name := strings.TrimSpace(parts[2])
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			fi.fields = append(fi.fields, name)
		}
		out2, _, _ := fi.rt.runTshark(ctx, "-G", "protocols")
		pseen := map[string]bool{}
		for _, line := range strings.Split(out2, "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) < 3 {
				continue
			}
			// 行格式：描述\t简称\t协议名（如 Lua Dissection\tLua Dissection\t_ws.lua）
			name := strings.TrimSpace(parts[2])
			if name == "" || strings.HasPrefix(name, "_ws.") || pseen[name] {
				continue
			}
			pseen[name] = true
			fi.protos = append(fi.protos, name)
		}
		sort.Strings(fi.fields)
		sort.Strings(fi.protos)
	})
}

// search 按关键词过滤字段与协议名（大小写不敏感），限制返回数量。
func (fi *fieldsIndex) search(q string, limit int) ([]string, []string) {
	fi.build()
	if limit <= 0 {
		limit = 50
	}
	q = strings.ToLower(strings.TrimSpace(q))
	match := func(list []string) []string {
		out := []string{}
		for _, v := range list {
			if q == "" || strings.Contains(strings.ToLower(v), q) {
				out = append(out, v)
				if len(out) >= limit {
					break
				}
			}
		}
		return out
	}
	return match(fi.fields), match(fi.protos)
}

// listFiles 返回会话用于解析/导出的采集文件（按 mtime 排序）。
func (m *captureManager) listFiles(cap *Capture) []string {
	return m.sortCaptureFiles(cap)
}

// getPackets 返回包列表（支持显示过滤器与分页）。
// 无过滤器时直接读取内存增量缓存；有过滤器时在采集文件上执行 tshark -Y 精确过滤。
// 历史会话首次查询时触发一次惰性解析（ensureHistoryParsed），把采集文件读入内存缓存。
// 返回 packets 切片、过滤后总数 total、已解析到第几包 parsedThrough。
func (m *captureManager) getPackets(cap *Capture, filter string, offset, limit int) ([]PacketRow, int, int, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	filter = strings.TrimSpace(filter)
	if filter != "" {
		if err := m.rt.validateDisplayFilter(context.Background(), filter); err != nil {
			return nil, 0, 0, fmt.Errorf("%w: %v", errInvalidFilter, err)
		}
	}
	// 历史会话（服务重启后扫描到的目录）没有内存缓存：首次查看时解析一次。
	m.ensureHistoryParsed(cap)

	cap.mu.Lock()
	mem := cap.packets
	parsedThrough := cap.lastPacket
	cap.mu.Unlock()

	if filter == "" {
		total := len(mem)
		end := offset + limit
		if offset >= total {
			return []PacketRow{}, total, parsedThrough, nil
		}
		if end > total {
			end = total
		}
		out := make([]PacketRow, end-offset)
		copy(out, mem[offset:end])
		return out, total, parsedThrough, nil
	}

	// 带显示过滤器：直接读采集文件做 tshark -Y 过滤（保证语义准确）。
	files := m.listFiles(cap)
	if len(files) == 0 {
		return []PacketRow{}, 0, parsedThrough, nil
	}
	rows, err := m.queryFiles(files, filter)
	if err != nil {
		return nil, 0, 0, err
	}
	total := len(rows)
	if offset >= total {
		return []PacketRow{}, total, parsedThrough, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return rows[offset:end], total, parsedThrough, nil
}

// queryFiles 在采集文件上执行显示过滤器并提取包列表字段。
// 多文件时逐个文件解析并累加帧号（第一帧从 1 开始全局编号）。
func (m *captureManager) queryFiles(files []string, filter string) ([]PacketRow, error) {
	var out []PacketRow
	base := 0
	for _, file := range files {
		args := append([]string{"-r", file}, fieldArgs(filter)...)
		// -Y 已在 fieldArgs 内追加；多文件逐个跑以兼容 file.number 每文件从 1 开始。
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		stdout, stderr, code := m.rt.runTshark(ctx, args...)
		cancel()
		if code != 0 && code != 2 {
			if code == 4 || isEmptyFilterErr(stderr) {
				return nil, fmt.Errorf("%w: 显示过滤器非法", errInvalidFilter)
			}
			return nil, fmt.Errorf("%w: %s", errUpstream, tsharkError(stderr))
		}
		localMax := 0
		for _, line := range strings.Split(strings.TrimRight(stdout, "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) < 8 {
				continue
			}
			localNo, err := atoiField(parts[0])
			if err != nil {
				continue
			}
			if localNo > localMax {
				localMax = localNo
			}
			row, ok := parseFieldsLine(line, base+localNo)
			if !ok {
				continue
			}
			out = append(out, row)
		}
		// 该文件的总帧数（无过滤）用于累计下一文件 base；这里用过滤后最大值近似不够准确，
		// 因此用本地最大 frame.number 作为偏移（与内存解析一致）。
		base += localMax
	}
	if out == nil {
		out = []PacketRow{}
	}
	return out, nil
}

// atoiField 解析整数字段（去空白）。
func atoiField(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

// packetDetail 返回单包详情：协议层级树（-V）与十六进制（-x）。
func (m *captureManager) packetDetail(cap *Capture, number int) (string, string, error) {
	files := m.listFiles(cap)
	if len(files) == 0 {
		return "", "", errNotFound
	}
	var tree, hex string
	for _, file := range files {
		args := []string{"-r", file, "-Y", fmt.Sprintf("frame.number == %d", number), "-V", "-x"}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		stdout, stderr, code := m.rt.runTshark(ctx, args...)
		cancel()
		if code != 0 && code != 2 {
			return "", "", fmt.Errorf("%w: %s", errUpstream, tsharkError(stderr))
		}
		if strings.TrimSpace(stdout) == "" {
			continue
		}
		t, h := splitTreeAndHex(stdout)
		tree, hex = t, h
		break
	}
	if tree == "" && hex == "" {
		return "", "", errNotFound
	}
	return tree, hex, nil
}

// splitTreeAndHex 把 tshark -V -x 输出拆分为协议树文本与十六进制部分。
// -V 输出与 -x 输出之间通常以空行分隔；hex 行形如 "0000  ..."。
func splitTreeAndHex(out string) (string, string) {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	hexStart := -1
	for i, line := range lines {
		// 十六进制行以 4 位偏移开头，后跟空格与字节。
		if len(line) > 5 && isHexOffset(line[:4]) && line[4] == ' ' {
			hexStart = i
			break
		}
	}
	if hexStart < 0 {
		return strings.TrimSpace(strings.Join(lines, "\n")), ""
	}
	treeLines := lines[:hexStart]
	// 去掉尾部空行。
	for len(treeLines) > 0 && strings.TrimSpace(treeLines[len(treeLines)-1]) == "" {
		treeLines = treeLines[:len(treeLines)-1]
	}
	hex := strings.Join(lines[hexStart:], "\n")
	return strings.Join(treeLines, "\n"), strings.TrimSpace(hex)
}

// isHexOffset 判断 4 个字符是否全为十六进制数字。
func isHexOffset(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// statsTypes 允许的统计类型。
var statsTypes = map[string]bool{
	"conv": true, "endpoints": true, "protocols": true, "io": true, "expert": true,
}

// getStats 按类型执行 tshark -z 统计并返回文本结果。
// type: conv(会话)/endpoints(端点)/protocols(协议层级)/io(IO 速率)/expert(专家信息)。
// proto: 仅 conv/endpoints 使用（tcp/udp/ip/eth），默认 tcp。
func (m *captureManager) getStats(cap *Capture, typ, proto, filter string) (string, error) {
	typ = strings.TrimSpace(typ)
	if !statsTypes[typ] {
		return "", fmt.Errorf("%w: 不支持的统计类型 %s", errInvalidRequest, typ)
	}
	filter = strings.TrimSpace(filter)
	if filter != "" {
		if err := m.rt.validateDisplayFilter(context.Background(), filter); err != nil {
			return "", fmt.Errorf("%w: %v", errInvalidFilter, err)
		}
	}
	files := m.listFiles(cap)
	if len(files) == 0 {
		return "", nil
	}
	// 多文件先合并为临时文件，再做统计（tshark 多 -r 行为不保证）。
	statFile, cleanup, err := m.mergeIfNeeded(files)
	if err != nil {
		return "", err
	}
	defer cleanup()

	var z string
	switch typ {
	case "conv":
		p := strings.TrimSpace(proto)
		if p == "" {
			p = "tcp"
		}
		if !map[string]bool{"tcp": true, "udp": true, "ip": true, "eth": true, "ipv6": true}[p] {
			return "", fmt.Errorf("%w: 不支持的协议 %s", errInvalidRequest, p)
		}
		z = "conv," + p
	case "endpoints":
		p := strings.TrimSpace(proto)
		if p == "" {
			p = "tcp"
		}
		if !map[string]bool{"tcp": true, "udp": true, "ip": true, "eth": true, "ipv6": true}[p] {
			return "", fmt.Errorf("%w: 不支持的协议 %s", errInvalidRequest, p)
		}
		z = "endpoints," + p
	case "protocols":
		z = "io,phs"
	case "io":
		z = "io,stat,1"
	case "expert":
		z = "expert"
	}
	args := []string{"-r", statFile, "-q", "-z", z}
	if filter != "" {
		args = append(args, "-Y", filter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	stdout, stderr, code := m.rt.runTshark(ctx, args...)
	cancel()
	if code != 0 && code != 2 {
		if code == 4 || isEmptyFilterErr(stderr) {
			return "", fmt.Errorf("%w: 显示过滤器非法", errInvalidFilter)
		}
		return "", fmt.Errorf("%w: %s", errUpstream, tsharkError(stderr))
	}
	return stdout, nil
}

// mergeIfNeeded 在多个采集文件时用 mergecap 合并为临时文件；单文件直接返回原路径。
// 返回文件路径与清理函数。
func (m *captureManager) mergeIfNeeded(files []string) (string, func(), error) {
	if len(files) == 1 {
		return files[0], func() {}, nil
	}
	if err := m.rt.EnsureTmpDir(); err != nil {
		return "", nil, fmt.Errorf("%w: %v", errUpstream, err)
	}
	out, err := os.CreateTemp(m.rt.TmpDir, "merged-*.pcapng")
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", errUpstream, err)
	}
	outPath := out.Name()
	_ = out.Close()
	args := append([]string{"-w", outPath}, files...)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := m.rt.command(ctx, m.rt.Mergecap, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.Remove(outPath)
		return "", nil, fmt.Errorf("%w: mergecap 失败：%s", errUpstream, tsharkError(stderr.String()))
	}
	return outPath, func() { _ = os.Remove(outPath) }, nil
}

// exportCapture 把会话导出为 pcapng 或 pcap（可带显示过滤器）。
// 返回导出的临时文件路径与清理函数。
func (m *captureManager) exportCapture(cap *Capture, format, filter string) (string, func(), error) {
	files := m.listFiles(cap)
	if len(files) == 0 {
		return "", nil, errNotFound
	}
	if format != "pcapng" && format != "pcap" {
		format = "pcapng"
	}
	filter = strings.TrimSpace(filter)
	if filter != "" {
		if err := m.rt.validateDisplayFilter(context.Background(), filter); err != nil {
			return "", nil, fmt.Errorf("%w: %v", errInvalidFilter, err)
		}
	}
	if err := m.rt.EnsureTmpDir(); err != nil {
		return "", nil, fmt.Errorf("%w: %v", errUpstream, err)
	}
	srcFile, cleanupSrc, err := m.mergeIfNeeded(files)
	if err != nil {
		return "", nil, err
	}
	defer cleanupSrc()

	out, err := os.CreateTemp(m.rt.TmpDir, "export-*.out")
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", errUpstream, err)
	}
	outPath := out.Name()
	_ = out.Close()

	args := []string{"-r", srcFile, "-w", outPath}
	if format == "pcap" {
		args = append(args, "-F", "pcap")
	}
	if filter != "" {
		args = append(args, "-Y", filter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := m.rt.command(ctx, m.rt.Tshark, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.Remove(outPath)
		if isEmptyFilterErr(stderr.String()) {
			return "", nil, fmt.Errorf("%w: 显示过滤器非法", errInvalidFilter)
		}
		return "", nil, fmt.Errorf("%w: 导出失败：%s", errUpstream, tsharkError(stderr.String()))
	}
	return outPath, func() { _ = os.Remove(outPath) }, nil
}

// importFile 把上传的 pcap/pcapng 保存为离线会话（状态 stopped），随后走与实时会话
// 相同的查询/统计/导出流程。只接受扩展名 .pcap/.pcapng（或 -F 可识别的抓包文件）。
func (m *captureManager) importFile(filename string, r io.Reader) (*Capture, error) {
	if !m.rt.Available() {
		return nil, errRuntimeUnavailable
	}
	ext := strings.ToLower(filepath.Ext(filename))
	if ext != ".pcap" && ext != ".pcapng" && ext != ".cap" {
		return nil, fmt.Errorf("%w: 只支持 .pcap/.pcapng 文件（收到 %q）", errInvalidRequest, filename)
	}
	if err := m.rt.EnsureTmpDir(); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidRequest, err)
	}
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("c-%03d", m.nextID)
	m.mu.Unlock()
	dir := filepath.Join(m.dataDir, "captures", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidRequest, err)
	}
	destName := "capture" + ext
	if ext == ".cap" {
		destName = "capture.pcap"
	}
	dest := filepath.Join(dir, destName)
	f, err := os.Create(dest)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("%w: %v", errInvalidRequest, err)
	}
	_, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("%w: 保存上传文件失败", errInvalidRequest)
	}
	cap := &Capture{
		ID:        id,
		Config:    CaptureConfig{Interface: filepath.Base(filename)},
		State:     CaptureStateStopped,
		Dir:       dir,
		StartedAt: time.Now(),
		StoppedAt: time.Now(),
		stoppedCh: make(chan struct{}),
		parseDone: make(chan struct{}),
	}
	close(cap.stoppedCh)
	// 离线会话没有后台解析循环：parseDone 创建即关闭，使 remove() 的等待逻辑一致。
	close(cap.parseDone)
	m.mu.Lock()
	m.captures[id] = cap
	m.order = append(m.order, id)
	m.mu.Unlock()
	// 离线文件直接同步解析一次，保证首个查询就有数据；不启动后台轮询。
	m.parseOnce(cap)
	if cap.lastErr != "" && len(cap.packets) == 0 {
		_ = os.RemoveAll(dir)
		m.mu.Lock()
		delete(m.captures, id)
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: 无法读取抓包文件：%s", errUpstream, cap.lastErr)
	}
	m.notify()
	return cap, nil
}

// fileExtForFormat 返回导出扩展名。
func fileExtForFormat(format string) string {
	if format == "pcap" {
		return ".pcap"
	}
	return ".pcapng"
}

// exportPathExists 判断临时文件是否可读。
func exportPathExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// baseName 取路径文件名。
func baseName(path string) string { return filepath.Base(path) }
