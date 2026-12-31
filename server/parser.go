package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxInMemoryPackets 是单个会话在内存中保留的包列表上限（环形缓存，界面显示最近条目）。
// 完整数据仍在采集文件里，导出与统计直接读文件，不依赖内存缓存。
const maxInMemoryPackets = 5000

// parseInterval 是增量解析轮询间隔。
const parseInterval = 500 * time.Millisecond

// fieldArgs 是包列表字段提取的 tshark 参数（与 PacketRow 字段顺序一致）。
// 使用 _ws.col.* 列伪字段与 frame.* 字段，输出制表符分隔、无表头、无引号。
func fieldArgs(filter string) []string {
	args := []string{"-T", "fields", "-E", "separator=/t", "-E", "quote=n", "-E", "occurrence=f",
		"-E", "header=n", "-E", "aggregator=|",
		"-e", "frame.number", "-e", "frame.time_relative",
		"-e", "_ws.col.Source", "-e", "_ws.col.Destination",
		"-e", "_ws.col.Protocol", "-e", "_ws.col.Info",
		"-e", "frame.len", "-e", "frame.protocols"}
	if strings.TrimSpace(filter) != "" {
		args = append(args, "-Y", filter)
	}
	return args
}

// parseFieldsLine 把一行 tshark -T fields 输出解析为 PacketRow。
// 字段以制表符分隔；Info 可能含制表符，取前 5 列、第 6 列到倒数 2 列为合并 Info。
func parseFieldsLine(line string, globalNo int) (PacketRow, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 8 {
		return PacketRow{}, false
	}
	row := PacketRow{Number: globalNo}
	row.Time = strings.TrimSpace(parts[1])
	row.Source = parts[2]
	row.Dest = parts[3]
	row.Protocol = parts[4]
	// 第 5 列起为 Info（若 Info 含制表符会多出列，最后两列固定是 len 与 protocols）。
	row.Info = strings.Join(parts[5:len(parts)-2], "\t")
	length, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-2]))
	if err == nil {
		row.Length = length
	}
	row.Protocols = parts[len(parts)-1]
	return row, true
}

// sortCaptureFiles 按修改时间升序返回采集文件（最旧 -> 最新写入）。
func (m *captureManager) sortCaptureFiles(cap *Capture) []string {
	files := m.captureFiles(cap)
	type fi struct {
		path  string
		mtime time.Time
	}
	sorted := make([]fi, 0, len(files))
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			sorted = append(sorted, fi{f, st.ModTime()})
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].mtime.Before(sorted[j].mtime)
	})
	out := make([]string, 0, len(sorted))
	for _, f := range sorted {
		out = append(out, f.path)
	}
	return out
}

// parseLoop 是会话的后台增量解析循环：每 parseInterval 读取新写入的完整包。
// 解析为异步、只读，不阻塞 dumpcap 采集进程。退出时关闭 parseDone，供 remove()
// 确认解析循环已结束（删除目录前必须等待，避免解析子进程与删除竞争）。
func (m *captureManager) parseLoop(cap *Capture) {
	defer close(cap.parseDone)
	ticker := time.NewTicker(parseInterval)
	defer ticker.Stop()
	for {
		select {
		case <-cap.stoppedCh:
			// 停止后再做一次最终解析，关闭时数据完整；正在删除时跳过，避免与删目录竞争。
			cap.mu.Lock()
			removing := cap.removing
			cap.mu.Unlock()
			if !removing {
				m.parseOnce(cap)
			}
			return
		case <-ticker.C:
			m.parseOnce(cap)
		}
	}
}

// ensureHistoryParsed 对历史会话做一次惰性解析（首次查看包列表时触发）。
// 历史会话只保留采集目录，服务重启后包列表为空；首次查询时读文件解析并缓存。
// 多个并发首次请求只会解析一次（historyParsed 标志在锁内检查）；删除中的会话跳过。
func (m *captureManager) ensureHistoryParsed(cap *Capture) {
	if !cap.History {
		return
	}
	cap.mu.Lock()
	if cap.historyParsed || cap.removing {
		cap.mu.Unlock()
		return
	}
	cap.historyParsed = true
	cap.mu.Unlock()
	m.parseOnce(cap)
}

// fileParseState 记录单个采集文件的已解析进度。
type fileParseState struct {
	parsedCount int   // 该文件已解析的帧数（文件内 frame.number 从 1 开始连续）
	base        int   // 该文件第 1 帧对应的全局帧号（文件出现时全局已解析帧数）
	seenSize    int64 // 上次解析时文件大小（加速判断）
	initialized bool
}

// parseOnce 对会话当前的采集文件做一次增量解析：
// 1. 按 mtime 排序文件；
// 2. 每个文件用 tshark -r <file> [-Y "frame.number > 已解析数"] 读取新增完整包；
// 3. 文件尾部未完整时 tshark 会报 cut short（退出码 2），但已完整包先输出：忽略该错误；
// 4. 解析结果追加到内存环形缓存（超过 maxInMemoryPackets 丢弃最旧）。
// 同一会话的 parseOnce 通过 parseMu 串行执行；正在删除（removing）时直接返回。
func (m *captureManager) parseOnce(cap *Capture) {
	cap.parseMu.Lock()
	defer cap.parseMu.Unlock()
	cap.mu.Lock()
	if cap.removing {
		cap.mu.Unlock()
		return
	}
	cap.mu.Unlock()
	files := m.sortCaptureFiles(cap)
	if len(files) == 0 {
		return
	}
	cap.mu.Lock()
	if cap.fileStates == nil {
		cap.fileStates = map[string]*fileParseState{}
	}
	cap.mu.Unlock()

	for _, file := range files {
		cap.mu.Lock()
		st, ok := cap.fileStates[file]
		if !ok {
			// 新文件首次出现：其第一帧的全局号 = 当前已解析帧号。
			st = &fileParseState{base: cap.lastPacket}
			cap.fileStates[file] = st
		}
		from := st.parsedCount
		base := st.base
		cap.mu.Unlock()

		filter := ""
		if from > 0 {
			filter = fmt.Sprintf("frame.number > %d", from)
		}
		args := append([]string{"-r", file}, fieldArgs(filter)...)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		stdout, stderr, code := m.rt.runTshark(ctx, args...)
		cancel()

		// 退出码 2 且 stderr 含 cut short：文件正在写入/尾部截断，已输出的完整包仍有效。
		timedOut := isCutShort(stderr)
		if code != 0 && code != 2 && code != 4 {
			cap.mu.Lock()
			cap.lastErr = tsharkError(stderr)
			cap.mu.Unlock()
			if timedOut {
				break
			}
			continue
		}
		if code == 4 || isEmptyFilterErr(stderr) {
			// 理论上不出现（内部过滤只含 frame.number）。
			continue
		}
		if code == 2 && !timedOut {
			// 其他截断/损坏；已输出完整包仍可用。
		}

		var added []PacketRow
		lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) < 8 {
				continue
			}
			localNo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil || localNo <= from {
				continue
			}
			row, ok := parseFieldsLine(line, base+localNo)
			if !ok {
				continue
			}
			added = append(added, row)
			if localNo > st.parsedCount {
				st.parsedCount = localNo
			}
		}
		if len(added) > 0 {
			cap.mu.Lock()
			cap.packets = append(cap.packets, added...)
			if len(cap.packets) > maxInMemoryPackets {
				cap.packets = cap.packets[len(cap.packets)-maxInMemoryPackets:]
			}
			if st.parsedCount > 0 {
				cap.lastPacket = base + st.parsedCount
			}
			cap.lastErr = ""
			cap.mu.Unlock()
			// 解析出新包时通知订阅者（SSE）。
			m.notify()
		}
		// 更新已见大小（仅用于调试/统计）。
		if info, err := os.Stat(file); err == nil {
			st.seenSize = info.Size()
		}
		// 如果 tshark 读取期间文件仍在增长（cut short），本轮结束，下一轮再续。
		if timedOut {
			break
		}
	}
}

// isCutShort 判断 tshark stderr 是否为截断文件警告（"cut short"/"truncated"）。
func isCutShort(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "cut short") || strings.Contains(low, "truncated") ||
		strings.Contains(low, "appears to have been")
}

// notify 通知 SSE 订阅者（最新包/状态变化）。
func (m *captureManager) notify() {
	if m.onChanged != nil {
		m.onChanged()
	}
}
