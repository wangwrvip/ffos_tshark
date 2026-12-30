package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

// defaultPort 是本地直接运行且未设置 FFOS_APP_SOCKET/FFOS_APP_PORT 时的默认端口。
const defaultPort = "18090"

// getenv 读取环境变量，缺失时返回默认值。
func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// ensureDumpcapTraversable 给数据目录补上 group/other 的 x 位（保留原 owner 位）。
// 原因：dumpcap 以 root 启动后会丢弃 capabilities（无 CAP_DAC_OVERRIDE），路径权限检查
// 退化为按 uid/gid/other 位判定；ffos 数据目录属主为专用用户、group=root、0700，
// 服务进程 gid=0 命中 group 位 --- 时无法进入目录，dumpcap 写 -w 文件会 EACCES。
// 只补 x 位不补 r，避免目录可被列；captures/<id>/ 仍由本服务创建为 root:root 0700。
func ensureDumpcapTraversable(dataDir string) error {
	return ensureTraversableX(dataDir)
}

// ensureTraversableX 给目录补上 group/other 的 x 位；目录不存在时返回 error。
func ensureTraversableX(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return nil
	}
	mode := st.Mode().Perm()
	if mode&0o011 == 0o011 {
		return nil
	}
	return os.Chmod(dir, mode|0o011)
}

// ensureTraversableTree 递归给目录树中每一级目录补 group/other 的 x 位（只补 x）。
// 用于 captures/ 与 tmp/ 下已存在的会话目录（ffos 重装时可能 chown 给专用用户）。
func ensureTraversableTree(root string) error {
	st, err := os.Stat(root)
	if err != nil {
		return nil
	}
	if !st.IsDir() {
		return nil
	}
	_ = ensureTraversableX(root)
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			_ = ensureTraversableTree(filepath.Join(root, e.Name()))
		}
	}
	return nil
}

// main 根据 ffos 注入的环境变量监听 Unix socket 或 127.0.0.1 端口并启动 HTTP 服务。
// 数据目录：FFOS_APP_DATA_DIR（抓包文件、缓存、临时导出）；配置目录：FFOS_APP_CONFIG_DIR。
func main() {
	dataDir := getenv("FFOS_APP_DATA_DIR", filepath.Join(".ffos-dev", "data"))
	configDir := getenv("FFOS_APP_CONFIG_DIR", filepath.Join(".ffos-dev", "config"))
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("create data dir failed: %v", err)
	}
	// dumpcap 以 root 启动后会清空 capabilities（只保留 NET_ADMIN/NET_RAW，丢失 CAP_DAC_OVERRIDE），
	// 此后访问权限按 uid/gid 位判定；ffos 安装时数据目录属主是专用用户（group=root、0700），
	// 服务以 root（gid=0）运行时命中 group 位 ---，dumpcap 写抓包文件会 EACCES。
	// 给数据目录补上 group/other 的 x 位（不可列目录、不可读内容），使 dumpcap 能进入
	// 由本服务创建的 captures/<id>/（root:root 0700）写盘。
	if err := ensureDumpcapTraversable(dataDir); err != nil {
		log.Printf("warning: adjust data dir traverse permission failed: %v", err)
	}
	// 重装时 ffos 会 chown -R 数据目录给专用用户，已有 captures/<id>/ 同样需要补 x 位；
	// 新会话目录在 start() 中创建后也会逐级补 x 位。
	for _, p := range []string{"captures", filepath.Join("tmp")} {
		_ = ensureTraversableTree(filepath.Join(dataDir, p))
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		log.Fatalf("create config dir failed: %v", err)
	}

	rt := newRuntime(dataDir, configDir)
	if err := rt.EnsureTmpDir(); err != nil {
		log.Printf("warning: ensure tmp dir failed: %v", err)
	}
	mgr := newCaptureManager(rt, dataDir)
	srv := newServer(rt, mgr)
	handler := srv.Handler()

	var (
		ln  net.Listener
		err error
	)
	if socket := os.Getenv("FFOS_APP_SOCKET"); socket != "" {
		_ = os.MkdirAll(filepath.Dir(socket), 0o755)
		_ = os.Remove(socket)
		ln, err = net.Listen("unix", socket)
		if err == nil {
			// 收紧 Unix socket 权限为 0600：网关是唯一客户端（见 ffos 应用开发指南）。
			_ = os.Chmod(socket, 0o600)
		}
	} else {
		port := os.Getenv("FFOS_APP_PORT")
		if port == "" {
			port = defaultPort
		}
		ln, err = net.Listen("tcp", "127.0.0.1:"+port)
	}
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}

	httpSrv := &http.Server{Handler: handler}
	// 优雅退出：收到 SIGTERM/SIGINT 时停止抓包子进程并清理临时文件。
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		mgr.stopAll()
		mgr.cleanupTemp()
		_ = os.Remove(filepath.Join(dataDir, "tmp"))
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	log.Printf("ffos tshark app listening on %s (tsharkAvailable=%v version=%s)", ln.Addr(), rt.Available(), srv.version)
	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve failed: %v", err)
	}
}
