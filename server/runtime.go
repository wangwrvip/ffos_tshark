package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Runtime 描述随包分发的 tshark 运行时（可执行文件、依赖库与协议数据目录）。
// 所有子进程通过环境变量（LD_LIBRARY_PATH / WIRESHARK_DATA_DIR / WIRESHARK_CONFIG_DIR）
// 定位到随包目录，不依赖目标系统安装 wireshark。
type Runtime struct {
	Root      string // 应用工作目录（安装目录）
	BinDir    string // <Root>/bin
	Tshark    string // <Root>/bin/tshark
	Dumpcap   string // <Root>/bin/dumpcap
	Capinfos  string // <Root>/bin/capinfos
	Mergecap  string // <Root>/bin/mergecap
	LibDir    string // <Root>/lib（依赖库）
	DataDir   string // <Root>/share/wireshark（协议/字段数据）
	ConfigDir string // $FFOS_APP_CONFIG_DIR/wireshark（个人配置，避免写用户家目录）
	TmpDir    string // $FFOS_APP_DATA_DIR/tmp（临时合并/导出文件）
}

// isExecutable 判断路径存在且为可执行普通文件。
func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode()&0o111 != 0
}

// newRuntime 以应用工作目录（进程当前目录）为根定位随包运行时；
// 缺失任意核心可执行文件时不报致命错误，由 Available() 降级为 UPSTREAM_ERROR。
func newRuntime(dataDir, configDir string) *Runtime {
	root, err := os.Getwd()
	if err != nil {
		root = "."
	}
	rt := &Runtime{
		Root:      root,
		BinDir:    filepath.Join(root, "bin"),
		Tshark:    filepath.Join(root, "bin", "tshark"),
		Dumpcap:   filepath.Join(root, "bin", "dumpcap"),
		Capinfos:  filepath.Join(root, "bin", "capinfos"),
		Mergecap:  filepath.Join(root, "bin", "mergecap"),
		LibDir:    filepath.Join(root, "lib"),
		DataDir:   filepath.Join(root, "share", "wireshark"),
		ConfigDir: filepath.Join(configDir, "wireshark"),
		TmpDir:    filepath.Join(dataDir, "tmp"),
	}
	return rt
}

// Available 报告 core 运行时（tshark 与 dumpcap）是否存在且可执行。
func (rt *Runtime) Available() bool {
	return isExecutable(rt.Tshark) && isExecutable(rt.Dumpcap)
}

// Env 返回子进程环境：继承当前环境，并追加/覆盖随包库路径、数据目录与配置目录。
// LD_LIBRARY_PATH 前置随包 lib/，保证 libwireshark 等依赖从随包目录加载；
// WIRESHARK_DATA_DIR 指向随包协议数据；WIRESHARK_CONFIG_DIR 指向数据目录内配置，
// 避免写入系统用户家目录。
func (rt *Runtime) Env() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+5)
	set := map[string]bool{}
	override := map[string]string{}
	if st, err := os.Stat(rt.LibDir); err == nil && st.IsDir() {
		override["LD_LIBRARY_PATH"] = rt.LibDir
	}
	if st, err := os.Stat(rt.DataDir); err == nil && st.IsDir() {
		override["WIRESHARK_DATA_DIR"] = rt.DataDir
	}
	override["WIRESHARK_CONFIG_DIR"] = rt.ConfigDir
	override["WIRESHARK_PLUGIN_DIR"] = filepath.Join(rt.Root, "lib", "wireshark")
	override["TMPDIR"] = rt.TmpDir
	for _, kv := range env {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if _, ok := override[key]; ok {
			continue
		}
		out = append(out, kv)
		set[key] = true
	}
	for k, v := range override {
		out = append(out, k+"="+v)
		_ = set
	}
	return out
}

// EnsureTmpDir 确保运行时临时目录存在。
func (rt *Runtime) EnsureTmpDir() error {
	if err := os.MkdirAll(rt.TmpDir, 0o700); err != nil {
		return err
	}
	return os.MkdirAll(rt.ConfigDir, 0o700)
}

// command 创建随包子进程命令（自带环境与工作目录）。
func (rt *Runtime) command(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = rt.Root
	cmd.Env = rt.Env()
	return cmd
}

// versionRe 从 tshark --version 输出提取版本号（如 "TShark (Wireshark) 4.2.2"）。
var versionRe = regexp.MustCompile(`TShark \(Wireshark\)\s+(\S+)`)

// Version 探测随包 tshark 版本号；不可用时返回空串。
func (rt *Runtime) Version() string {
	if !isExecutable(rt.Tshark) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := rt.command(ctx, rt.Tshark, "--version")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ""
	}
	m := versionRe.FindStringSubmatch(out.String())
	if m == nil {
		return ""
	}
	return m[1]
}

// runTshark 以超时执行 tshark 并返回 stdout/stderr 与退出码；不把非零退出码当 Go error 返回。
func (rt *Runtime) runTshark(ctx context.Context, args ...string) (string, string, int) {
	cmd := rt.command(ctx, rt.Tshark, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return out.String(), errBuf.String(), code
}

// isEmptyFilterErr 判断 stderr 是否包含显示过滤器非法提示（tshark 退出码 4）。
func isEmptyFilterErr(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "invalid filter") || strings.Contains(low, "isn't a valid") ||
		strings.Contains(low, "not a valid") || strings.Contains(low, "invalid display filter")
}

// tsharkError 返回运行 tshark 的错误描述（优先 stderr 最后一行有效文本）。
func tsharkError(stderr string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "Running as user ") || strings.Contains(l, "cap_set_proc") {
			continue
		}
		return l
	}
	return "tshark 执行失败"
}

// validateDisplayFilter 通过真实 tshark 校验显示过滤器语法：
// 用 -Y 过滤器读取空输入（不存在的文件）前的编译检查并不稳定，这里直接以最小样本文件校验。
// 返回 nil 表示合法；非法返回错误。
func (rt *Runtime) validateDisplayFilter(ctx context.Context, filter string) error {
	if strings.TrimSpace(filter) == "" {
		return nil
	}
	if !rt.Available() {
		return fmt.Errorf("tshark 运行时不可用")
	}
	// 用 tshark 对过滤表达式做编译检查：-Y 在开始输出前编译，遇到非法过滤器退出码为 4。
	sample := filepath.Join(rt.TmpDir, "filter-probe.pcap")
	if _, err := os.Stat(sample); err != nil {
		if err := writeEmptyPcap(sample); err != nil {
			return err
		}
	}
	_, stderr, code := rt.runTshark(ctx, "-r", sample, "-Y", filter, "-T", "fields", "-e", "frame.number")
	if code == 0 {
		return nil
	}
	if code == 4 || isEmptyFilterErr(stderr) {
		return fmt.Errorf("显示过滤器非法：%s", strings.TrimSpace(filter))
	}
	// 其他错误（如运行时缺失）不当作过滤器非法。
	if code != 0 {
		return fmt.Errorf("校验显示过滤器失败：%s", tsharkError(stderr))
	}
	return nil
}
