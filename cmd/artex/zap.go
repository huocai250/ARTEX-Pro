package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
)

const zapMCPAddress = "127.0.0.1:8282"

type zapRuntime struct {
	cmd        *exec.Cmd
	done       chan struct{}
	ready      chan error
	exitErr    error
	configPath string
	home       string
	closeOnce  sync.Once
}

type redactingWriter struct {
	mu      sync.Mutex
	dst     io.Writer
	secret  string
	pending string
}

func (writer *redactingWriter) Write(data []byte) (int, error) {
	written := len(data)
	if written == 0 {
		return 0, nil
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()

	if writer.secret == "" {
		_, err := writer.dst.Write(data)
		return written, err
	}

	combined := writer.pending + string(data)
	flushUntil := len(combined)
	maxPrefix := len(writer.secret) - 1
	if maxPrefix > len(combined) {
		maxPrefix = len(combined)
	}
	for size := maxPrefix; size > 0; size-- {
		if strings.HasSuffix(combined, writer.secret[:size]) {
			flushUntil = len(combined) - size
			break
		}
	}

	output := strings.ReplaceAll(combined[:flushUntil], writer.secret, "[REDACTED]")
	writer.pending = combined[flushUntil:]
	if output == "" {
		return written, nil
	}
	_, err := io.WriteString(writer.dst, output)
	return written, err
}

func (writer *redactingWriter) Flush() error {
	writer.mu.Lock()
	defer writer.mu.Unlock()
	output := strings.ReplaceAll(writer.pending, writer.secret, "[REDACTED]")
	writer.pending = ""
	if output == "" {
		return nil
	}
	_, err := io.WriteString(writer.dst, output)
	return err
}

func startZAPRuntime() (*zapRuntime, error) {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_ZAP_ENABLED")), "true") {
		return nil, nil
	}
	executable, err := resolveZAPExecutable()
	if err != nil {
		return nil, err
	}
	if err := ensureZAPMCPPortAvailable(); err != nil {
		return nil, err
	}

	key, err := zapSecret()
	if err != nil {
		return nil, fmt.Errorf("生成 ZAP 密钥失败: %w", err)
	}

	configPath, err := writeZAPConfig(key)
	if err != nil {
		return nil, fmt.Errorf("创建 ZAP 配置失败: %w", err)
	}
	home, err := os.MkdirTemp("", "artex-zap-home-")
	if err != nil {
		_ = os.Remove(configPath)
		return nil, fmt.Errorf("创建 ZAP 临时目录失败: %w", err)
	}
	if err := seedZAPPlugins(executable, home); err != nil {
		_ = os.Remove(configPath)
		_ = os.RemoveAll(home)
		return nil, fmt.Errorf("准备 ZAP 插件失败: %w", err)
	}

	cmd := newZAPCommand(executable, []string{"-daemon", "-silent", "-dir", home, "-loglevel", "WARN", "-configfile", configPath})
	prepareZAPCommand(cmd)
	stdout := &redactingWriter{dst: os.Stdout, secret: key}
	stderr := &redactingWriter{dst: os.Stderr, secret: key}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = os.Remove(configPath)
		_ = os.RemoveAll(home)
		return nil, fmt.Errorf("启动 ZAP 失败: %w", err)
	}

	runtime := &zapRuntime{
		cmd:        cmd,
		done:       make(chan struct{}),
		ready:      make(chan error, 1),
		configPath: configPath,
		home:       home,
	}
	go func() {
		runtime.exitErr = cmd.Wait()
		if err := stdout.Flush(); err != nil {
			log.Printf("[zap] 转发标准输出失败: %v", err)
		}
		if err := stderr.Flush(); err != nil {
			log.Printf("[zap] 转发标准错误失败: %v", err)
		}
		close(runtime.done)
	}()
	go func() {
		runtime.ready <- waitForZAP(runtime, 90*time.Second)
		close(runtime.ready)
	}()
	return runtime, nil
}

func zapLauncherName() string {
	if runtime.GOOS == "windows" {
		return "zap.bat"
	}
	return "zap.sh"
}

// resolveZAPExecutable keeps Docker's /opt/zap layout as the first-party
// default while allowing the native all-in-one installer to provide a
// self-contained ZAP directory on Windows, macOS and Linux.
func resolveZAPExecutable() (string, error) {
	launcher := zapLauncherName()
	if override := strings.TrimSpace(os.Getenv("ARTEX_ZAP_PATH")); override != "" {
		path := filepath.Clean(override)
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("ARTEX_ZAP_PATH 指向的 ZAP 不存在: %w", err)
		}
		if info.IsDir() {
			path = filepath.Join(path, launcher)
			info, err = os.Stat(path)
			if err != nil {
				return "", fmt.Errorf("ARTEX_ZAP_PATH 目录下未找到 %s: %w", launcher, err)
			}
		}
		if info.IsDir() {
			return "", fmt.Errorf("ARTEX_ZAP_PATH 不是可执行启动脚本: %s", path)
		}
		return path, nil
	}

	var candidates []string
	if executable, err := os.Executable(); err == nil {
		dir := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(dir, "..", "tools", "zap", launcher),
			filepath.Join(dir, "tools", "zap", launcher),
		)
	}
	switch runtime.GOOS {
	case "linux":
		candidates = append(candidates, "/opt/zap/zap.sh")
	case "darwin":
		candidates = append(candidates,
			"/Applications/ZAP.app/Contents/Resources/zap.sh",
			"/opt/homebrew/bin/zap.sh",
			"/usr/local/bin/zap.sh",
		)
	}
	if path, err := exec.LookPath(launcher); err == nil {
		candidates = append(candidates, path)
	}
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return filepath.Clean(candidate), nil
		}
	}
	return "", fmt.Errorf("未找到 ZAP：请使用完整版安装器，或设置 ARTEX_ZAP_PATH 指向 %s", launcher)
}

func newZAPCommand(executable string, args []string) *exec.Cmd {
	if runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(executable), ".bat") {
		commandArgs := append([]string{"/d", "/s", "/c", executable}, args...)
		cmd := exec.Command("cmd.exe", commandArgs...)
		cmd.Dir = filepath.Dir(executable)
		return cmd
	}
	return exec.Command(executable, args...)
}

// ZAP reads add-ons from <dir>/plugin, so an isolated --dir must receive the
// bundled .zap files before startup. Otherwise the MCP add-on is never loaded
// even though it ships next to the launcher.
func seedZAPPlugins(executable, home string) error {
	sourceDir := filepath.Join(filepath.Dir(executable), "plugin")
	entries, err := os.ReadDir(sourceDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", sourceDir, err)
	}
	pluginDir := filepath.Join(home, "plugin")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		return fmt.Errorf("创建 %s 失败: %w", pluginDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".zap") {
			continue
		}
		source := filepath.Join(sourceDir, entry.Name())
		destination := filepath.Join(pluginDir, entry.Name())
		if err := copyZAPPlugin(source, destination); err != nil {
			return err
		}
	}
	return nil
}

func copyZAPPlugin(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("打开 ZAP 插件 %s 失败: %w", source, err)
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("创建 ZAP 插件副本 %s 失败: %w", destination, err)
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return fmt.Errorf("复制 ZAP 插件 %s 失败: %w", source, err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("保存 ZAP 插件副本 %s 失败: %w", destination, err)
	}
	return nil
}

// ensureZAPMCPPortAvailable rejects an existing listener instead of attaching a
// new ARTEX boot to an unknown ZAP process with a potentially different key.
// A later boot can then keep the control plane available while surfacing a
// deterministic operator action, rather than entering a restart loop.
func ensureZAPMCPPortAvailable() error {
	listener, err := net.Listen("tcp", zapMCPAddress)
	if err != nil {
		return fmt.Errorf("ZAP MCP 端口 %s 已被占用，拒绝连接未知实例: %w", zapMCPAddress, err)
	}
	if err := listener.Close(); err != nil {
		return fmt.Errorf("释放 ZAP MCP 端口探测 listener: %w", err)
	}
	return nil
}

func zapSecret() (string, error) {
	if key := os.Getenv("ARTEX_MCP_SECRET_ZAP_KEY"); key != "" {
		return key, nil
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(raw[:])
	if err := os.Setenv("ARTEX_MCP_SECRET_ZAP_KEY", key); err != nil {
		return "", err
	}
	return key, nil
}

func writeZAPConfig(key string) (string, error) {
	if strings.IndexFunc(key, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("ZAP 密钥不能包含控制字符")
	}
	file, err := os.CreateTemp("", "artex-zap-*.properties")
	if err != nil {
		return "", err
	}
	path := file.Name()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	escapedKey := strings.ReplaceAll(key, `\`, `\\`)
	contents := strings.Join([]string{
		"mcp.enabled=true",
		"mcp.port=8282",
		"mcp.securityKeyEnabled=true",
		"mcp.securityKey=" + escapedKey,
		"mcp.secureOnly=false",
		"",
	}, "\n")
	if _, err := file.WriteString(contents); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func waitForZAP(runtime *zapRuntime, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", zapMCPAddress, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-runtime.done:
			if runtime.exitErr == nil {
				return fmt.Errorf("ZAP 在 MCP listener 就绪前退出")
			}
			return fmt.Errorf("ZAP 在 MCP listener 就绪前退出: %w", runtime.exitErr)
		default:
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("等待 ZAP MCP listener 超时")
}

func (runtime *zapRuntime) Done() <-chan struct{} {
	if runtime == nil {
		return nil
	}
	return runtime.done
}

func (runtime *zapRuntime) Ready() <-chan error {
	if runtime == nil {
		return nil
	}
	return runtime.ready
}

func (runtime *zapRuntime) Close() {
	if runtime == nil {
		return
	}
	runtime.closeOnce.Do(func() {
		if runtime.cmd != nil && runtime.cmd.Process != nil && runtime.done != nil {
			select {
			case <-runtime.done:
				// The process already exited; never signal a potentially reused PID.
			default:
				_ = stopZAPCommand(runtime.cmd)
				select {
				case <-runtime.done:
				case <-time.After(10 * time.Second):
					_ = runtime.cmd.Process.Kill()
					<-runtime.done
				}
			}
		}
		if runtime.configPath != "" {
			_ = os.Remove(runtime.configPath)
		}
		if runtime.home != "" {
			_ = os.RemoveAll(filepath.Clean(runtime.home))
		}
	})
}
