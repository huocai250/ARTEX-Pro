package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/gorilla/websocket"
)

const xssInstrumentationScript = `(function(){try{window.__artexXssEvents=[];['alert','prompt','confirm'].forEach(function(n){var orig=window[n];Object.defineProperty(window,n,{configurable:true,writable:true,value:function(){var a=[];try{a=Array.prototype.slice.call(arguments).map(function(x){try{return String(x)}catch(e){return ''}})}catch(e){};try{window.__artexXssEvents.push({type:n,args:a,at:Date.now()})}catch(e){};return orig?orig.apply(window,arguments):undefined;}});});}catch(e){}})();`

type browserXSSInput struct {
	URL            string            `json:"url"`
	WaitMs         int               `json:"wait_ms"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	VerifyJS       string            `json:"verify_js"`
	Headers        map[string]string `json:"headers"`
	Proxy          string            `json:"proxy"`
}

type xssHookEvent struct {
	Type string   `json:"type"`
	Args []string `json:"args"`
	At   int64    `json:"at,omitempty"`
}

type browserXSSSnapshot struct {
	HookEvents []xssHookEvent  `json:"events"`
	Markers    map[string]bool `json:"markers"`
	Title      string          `json:"title"`
	URL        string          `json:"url"`
	Body       string          `json:"body"`
	HTML       string          `json:"html"`
}

type browserXSSResult struct {
	Executed       bool            `json:"executed"`
	Reasons        []string        `json:"reasons"`
	ExecutedBy     string          `json:"executed_by,omitempty"`
	Browser        string          `json:"browser"`
	URL            string          `json:"url"`
	FinalURL       string          `json:"final_url"`
	Title          string          `json:"title"`
	Dialogs        []string        `json:"dialogs"`
	HookEvents     []xssHookEvent  `json:"hook_events"`
	Markers        map[string]bool `json:"markers"`
	Console        []string        `json:"console"`
	Exceptions     []string        `json:"exceptions,omitempty"`
	Requests       []string        `json:"requests"`
	VerifyJSTruthy *bool           `json:"verify_js_truthy,omitempty"`
	VerifyJSError  string          `json:"verify_js_error,omitempty"`
	BodyExcerpt    string          `json:"body_excerpt,omitempty"`
	Note           string          `json:"note"`
}

type cdpMessage struct {
	ID     int             `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *cdpError       `json:"error,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cdpEvent struct {
	Method string
	Params json.RawMessage
}

type cdpClient struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  int
	pending map[int]chan cdpMessage
	events  chan cdpEvent
	done    chan struct{}
	readErr error
}

func dialCDP(ctx context.Context, wsURL string) (*cdpClient, error) {
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, Proxy: nil}
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return nil, err
	}
	c := &cdpClient{
		conn: conn, pending: map[int]chan cdpMessage{}, events: make(chan cdpEvent, 512), done: make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *cdpClient) readLoop() {
	defer close(c.done)
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			c.mu.Lock()
			c.readErr = err
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.mu.Unlock()
			return
		}
		var msg cdpMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		if msg.ID != 0 {
			c.mu.Lock()
			ch := c.pending[msg.ID]
			delete(c.pending, msg.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
			continue
		}
		if msg.Method != "" {
			select {
			case c.events <- cdpEvent{Method: msg.Method, Params: msg.Params}:
			default:
			}
		}
	}
}

func (c *cdpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan cdpMessage, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	payload := map[string]any{"id": id, "method": method}
	if params != nil {
		payload["params"] = params
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	c.writeMu.Lock()
	err = c.conn.WriteMessage(websocket.TextMessage, data)
	c.writeMu.Unlock()
	if err != nil {
		c.removePending(id)
		return nil, err
	}
	select {
	case msg, ok := <-ch:
		if !ok {
			c.mu.Lock()
			readErr := c.readErr
			c.mu.Unlock()
			return nil, fmt.Errorf("浏览器调试连接已关闭: %v", readErr)
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("CDP %s: %d %s", method, msg.Error.Code, msg.Error.Message)
		}
		return msg.Result, nil
	case <-ctx.Done():
		c.removePending(id)
		return nil, ctx.Err()
	case <-c.done:
		return nil, fmt.Errorf("浏览器调试连接已关闭")
	}
}

func (c *cdpClient) removePending(id int) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *cdpClient) close() {
	_ = c.conn.Close()
}

// findHeadlessBrowser 返回可用于实测的 Chromium/Chrome/Edge 可执行文件。
// 可用 ARTEX_BROWSER_PATH 显式指定，自动发现同时覆盖 PATH、Playwright 缓存和常见安装路径。
func findHeadlessBrowser() string {
	for _, key := range []string{"ARTEX_BROWSER_PATH", "ARTEX_CHROME_PATH", "CHROME_PATH"} {
		if p := strings.TrimSpace(os.Getenv(key)); p != "" {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	pathNames := []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "microsoft-edge", "microsoft-edge-stable", "msedge"}
	for _, name := range pathNames {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	home, _ := os.UserHomeDir()
	patterns := []string{}
	if runtime.GOOS == "windows" {
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
			if strings.TrimSpace(base) == "" {
				continue
			}
			patterns = append(patterns,
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(base, "Chromium", "Application", "chrome.exe"),
			)
		}
		if home != "" {
			patterns = append(patterns,
				filepath.Join(home, "AppData", "Local", "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(home, "AppData", "Local", "Microsoft", "Edge", "Application", "msedge.exe"),
			)
		}
	}
	var roots []string
	if v := strings.TrimSpace(os.Getenv("PLAYWRIGHT_BROWSERS_PATH")); v != "" {
		roots = append(roots, v)
	}
	if home != "" {
		roots = append(roots,
			filepath.Join(home, ".cache", "ms-playwright"),
			filepath.Join(home, "AppData", "Local", "ms-playwright"),
		)
	}
	roots = append(roots, "/ms-playwright", "/root/.cache/ms-playwright")
	if matches, _ := filepath.Glob("/home/*/.cache/ms-playwright"); len(matches) > 0 {
		roots = append(roots, matches...)
	}
	for _, root := range roots {
		for _, glob := range []string{
			"chromium-*/chrome-linux*/chrome",
			"chromium-*/chrome-linux*/headless_shell",
			"chromium_headless_shell-*/chrome-linux*/headless_shell",
			"chrome-*/chrome-linux*/chrome",
			"chromium-*/chrome-win*/chrome.exe",
			"chromium_headless_shell-*/chrome-win*/headless_shell.exe",
		} {
			patterns = append(patterns, filepath.Join(root, filepath.FromSlash(glob)))
		}
	}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, p := range matches {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

func createCDPTarget(ctx context.Context, port int) (string, error) {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/new?about:blank", port)
	var lastErr error
	for _, method := range []string{http.MethodPut, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
		if err != nil {
			return "", err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			continue
		}
		var target struct {
			WS string `json:"webSocketDebuggerUrl"`
		}
		if err := json.Unmarshal(body, &target); err != nil || target.WS == "" {
			lastErr = fmt.Errorf("调试目标响应缺少 webSocketDebuggerUrl")
			continue
		}
		return target.WS, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无法创建调试页面")
	}
	return "", lastErr
}

func evalJSValue(ctx context.Context, client *cdpClient, expression string) (json.RawMessage, string, error) {
	raw, err := client.call(ctx, "Runtime.evaluate", map[string]any{
		"expression": expression, "returnByValue": true, "awaitPromise": false,
	})
	if err != nil {
		return nil, "", err
	}
	var out struct {
		Result struct {
			Value       json.RawMessage `json:"value"`
			Description string          `json:"description"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, "", err
	}
	if out.ExceptionDetails != nil {
		desc := strings.TrimSpace(out.ExceptionDetails.Text + " " + out.ExceptionDetails.Exception.Description)
		return nil, desc, fmt.Errorf("页面脚本异常: %s", desc)
	}
	return out.Result.Value, "", nil
}

type headlessBrowserProcess struct {
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	output  *bytes.Buffer
	port    int
}

func (p *headlessBrowserProcess) stop() {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func browserOutputTail(out string) string {
	msg := strings.TrimSpace(out)
	if len(msg) > 1800 {
		msg = msg[len(msg)-1800:]
	}
	return msg
}

func reserveBrowserDebugPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// startHeadlessBrowser 使用显式回环调试端口并主动探测 /json/version。
// 部分 Linux 无头环境不生成 DevToolsActivePort，或把监听地址写入被丢弃的 stdout。
func startHeadlessBrowser(runCtx context.Context, exe, userDir, headlessFlag string, input browserXSSInput) (*headlessBrowserProcess, error) {
	port, err := reserveBrowserDebugPort()
	if err != nil {
		return nil, fmt.Errorf("分配浏览器调试端口失败: %w", err)
	}
	args := []string{
		headlessFlag, "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
		"--remote-debugging-address=127.0.0.1", "--remote-debugging-port=" + strconv.Itoa(port), "--user-data-dir=" + userDir,
		"--no-first-run", "--no-default-browser-check", "--disable-extensions",
		"--disable-background-networking", "--ignore-certificate-errors", "--window-size=1280,900",
	}
	if proxy := strings.TrimSpace(input.Proxy); proxy != "" {
		args = append(args, "--proxy-server="+proxy)
	}
	args = append(args, "about:blank")
	cmd := exec.CommandContext(runCtx, exe, args...)
	output := &bytes.Buffer{}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动无头浏览器失败: %w", err)
	}
	proc := &headlessBrowserProcess{cmd: cmd, done: make(chan struct{}), output: output, port: port}
	go func() {
		proc.waitErr = cmd.Wait()
		close(proc.done)
	}()

	deadline := time.Now().Add(10 * time.Second)
	client := &http.Client{Timeout: 400 * time.Millisecond}
	versionURL := fmt.Sprintf("http://127.0.0.1:%d/json/version", port)
	for {
		select {
		case <-proc.done:
			return nil, fmt.Errorf("浏览器提前退出（%v）: %s", proc.waitErr, browserOutputTail(output.String()))
		default:
		}
		reqCtx, cancel := context.WithTimeout(runCtx, 400*time.Millisecond)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, versionURL, nil)
		if reqErr == nil {
			resp, doErr := client.Do(req)
			if doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == http.StatusOK {
					return proc, nil
				}
			} else {
				cancel()
			}
		} else {
			cancel()
		}
		if time.Now().After(deadline) {
			proc.stop()
			return nil, fmt.Errorf("等待浏览器调试端口超时: %s", browserOutputTail(output.String()))
		}
		select {
		case <-proc.done:
			return nil, fmt.Errorf("浏览器提前退出（%v）: %s", proc.waitErr, browserOutputTail(output.String()))
		case <-runCtx.Done():
			proc.stop()
			return nil, runCtx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func launchHeadlessBrowser(runCtx context.Context, exe, rootDir string, input browserXSSInput) (*headlessBrowserProcess, error) {
	var errs []string
	attempts := []struct {
		name string
		flag string
	}{
		{name: "new", flag: "--headless=new"},
		{name: "legacy", flag: "--headless"},
	}
	for _, attempt := range attempts {
		profileDir := filepath.Join(rootDir, attempt.name)
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			errs = append(errs, fmt.Sprintf("%s 创建配置目录失败: %v", attempt.name, err))
			continue
		}
		proc, err := startHeadlessBrowser(runCtx, exe, profileDir, attempt.flag, input)
		if err == nil {
			return proc, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", attempt.name, err))
		if runCtx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
}

func verifyBrowserXSS(ctx context.Context, exe string, input browserXSSInput) (browserXSSResult, error) {
	result := browserXSSResult{
		Browser: exe, URL: input.URL, Dialogs: []string{}, HookEvents: []xssHookEvent{},
		Markers: map[string]bool{}, Console: []string{}, Exceptions: []string{}, Requests: []string{}, Reasons: []string{},
		Note: "executed 仅表示检测到 JS 对话/钩子/标记或 verify_js 为真，仍须结合请求中注入点与响应上下文确认因果关系",
	}
	waitMs := input.WaitMs
	if waitMs <= 0 {
		waitMs = 1800
	}
	if waitMs < 200 {
		waitMs = 200
	}
	if waitMs > 10000 {
		waitMs = 10000
	}
	timeoutSeconds := input.TimeoutSeconds
	if timeoutSeconds <= 0 {
		timeoutSeconds = 15
	}
	if timeoutSeconds < 3 {
		timeoutSeconds = 3
	}
	if timeoutSeconds > 45 {
		timeoutSeconds = 45
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	userDir, err := os.MkdirTemp("", "artex-xss-browser-")
	if err != nil {
		return result, fmt.Errorf("创建浏览器临时目录失败: %w", err)
	}
	proc, err := launchHeadlessBrowser(runCtx, exe, userDir, input)
	if err != nil {
		_ = os.RemoveAll(userDir)
		return result, fmt.Errorf("启动无头浏览器失败: %w", err)
	}
	port := proc.port
	defer func() {
		proc.stop()
		_ = os.RemoveAll(userDir)
	}()
	wsURL, err := createCDPTarget(runCtx, port)
	if err != nil {
		return result, fmt.Errorf("创建浏览器调试目标失败: %w", err)
	}
	client, err := dialCDP(runCtx, wsURL)
	if err != nil {
		return result, fmt.Errorf("连接浏览器调试端口失败: %w", err)
	}
	defer client.close()
	for _, domain := range []string{"Page.enable", "Runtime.enable", "Network.enable"} {
		if _, err := client.call(runCtx, domain, map[string]any{}); err != nil {
			return result, err
		}
	}
	if len(input.Headers) > 0 {
		headers := map[string]string{}
		for k, v := range input.Headers {
			if strings.TrimSpace(k) != "" {
				headers[k] = v
			}
		}
		if len(headers) > 0 {
			if _, err := client.call(runCtx, "Network.setExtraHTTPHeaders", map[string]any{"headers": headers}); err != nil {
				return result, err
			}
		}
	}
	if _, err := client.call(runCtx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": xssInstrumentationScript}); err != nil {
		return result, err
	}
	navRaw, err := client.call(runCtx, "Page.navigate", map[string]any{"url": input.URL})
	if err != nil {
		return result, err
	}
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	_ = json.Unmarshal(navRaw, &nav)
	if nav.ErrorText != "" {
		result.Reasons = append(result.Reasons, "navigation_error")
		result.Exceptions = append(result.Exceptions, "navigation: "+nav.ErrorText)
		return result, nil
	}
	seenRequests := map[string]bool{}
	seenConsole := map[string]bool{}
	waitTimer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
	defer waitTimer.Stop()
waitLoop:
	for {
		select {
		case ev := <-client.events:
			switch ev.Method {
			case "Page.javascriptDialogOpening":
				var p struct{ Message, Type, URL string }
				_ = json.Unmarshal(ev.Params, &p)
				msg := strings.TrimSpace(p.Message)
				if msg == "" {
					msg = "(empty dialog)"
				}
				result.Dialogs = append(result.Dialogs, fmt.Sprintf("%s: %s", p.Type, msg))
				dialogCtx, dialogCancel := context.WithTimeout(runCtx, 1500*time.Millisecond)
				_, _ = client.call(dialogCtx, "Page.handleJavaScriptDialog", map[string]any{"accept": false})
				dialogCancel()
			case "Runtime.consoleAPICalled":
				var p struct {
					Type string `json:"type"`
					Args []struct {
						Value       any    `json:"value"`
						Description string `json:"description"`
					} `json:"args"`
				}
				if json.Unmarshal(ev.Params, &p) == nil {
					parts := make([]string, 0, len(p.Args))
					for _, arg := range p.Args {
						if arg.Description != "" {
							parts = append(parts, arg.Description)
						} else if arg.Value != nil {
							parts = append(parts, fmt.Sprint(arg.Value))
						}
					}
					line := strings.TrimSpace(strings.Join(parts, " "))
					if line != "" && len(seenConsole) < 30 && !seenConsole[line] {
						seenConsole[line] = true
						result.Console = append(result.Console, line)
					}
				}
			case "Runtime.exceptionThrown":
				var p struct {
					ExceptionDetails struct {
						Text      string `json:"text"`
						Exception struct {
							Description string `json:"description"`
						} `json:"exception"`
					} `json:"exceptionDetails"`
				}
				if json.Unmarshal(ev.Params, &p) == nil {
					msg := strings.TrimSpace(p.ExceptionDetails.Exception.Description)
					if msg == "" {
						msg = strings.TrimSpace(p.ExceptionDetails.Text)
					}
					if msg != "" && len(result.Exceptions) < 20 {
						result.Exceptions = append(result.Exceptions, msg)
					}
				}
			case "Network.requestWillBeSent":
				var p struct {
					Request struct {
						URL string `json:"url"`
					} `json:"request"`
				}
				if json.Unmarshal(ev.Params, &p) == nil {
					u := p.Request.URL
					if (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) && !seenRequests[u] && len(result.Requests) < 50 {
						seenRequests[u] = true
						result.Requests = append(result.Requests, u)
					}
				}
			}
		case <-waitTimer.C:
			break waitLoop
		case <-runCtx.Done():
			return result, runCtx.Err()
		}
	}
	const snapshotExpr = `(() => { try {
  const ev = Array.isArray(window.__artexXssEvents) ? window.__artexXssEvents.slice(0, 20) : [];
  const markers = {};
  ['__artexXss','artexXssExecuted','xssTriggered','__xss','xss','xssed'].forEach(k => { try { markers[k] = Boolean(window[k]); } catch (e) { markers[k] = false; } });
  return JSON.stringify({events: ev, markers: markers, title: document.title || '', url: location.href || '', body: (document.body ? (document.body.innerText || '') : '').slice(0, 1200), html: (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 2400)});
} catch (e) { return JSON.stringify({events: [], markers: {}, title: '', url: '', body: '', html: String(e)}); } })()`
	rawValue, _, err := evalJSValue(runCtx, client, snapshotExpr)
	if err == nil {
		var jsonStr string
		if json.Unmarshal(rawValue, &jsonStr) == nil {
			var snap browserXSSSnapshot
			if json.Unmarshal([]byte(jsonStr), &snap) == nil {
				result.FinalURL = snap.URL
				result.Title = snap.Title
				result.HookEvents = snap.HookEvents
				if len(snap.Markers) > 0 {
					result.Markers = snap.Markers
				}
				result.BodyExcerpt = snap.Body
			}
		}
	} else if len(result.Exceptions) < 20 {
		result.Exceptions = append(result.Exceptions, "snapshot: "+err.Error())
	}
	if strings.TrimSpace(input.VerifyJS) != "" {
		expr := fmt.Sprintf(`(() => { try { return Boolean(%s); } catch (e) { return 'ERR:' + String(e); } })()`, input.VerifyJS)
		verifyRaw, _, verifyErr := evalJSValue(runCtx, client, expr)
		if verifyErr != nil {
			result.VerifyJSError = verifyErr.Error()
		} else {
			var truthy bool
			var errText string
			if json.Unmarshal(verifyRaw, &truthy) == nil {
				result.VerifyJSTruthy = &truthy
			} else if json.Unmarshal(verifyRaw, &errText) == nil && strings.HasPrefix(errText, "ERR:") {
				result.VerifyJSError = strings.TrimPrefix(errText, "ERR:")
			}
		}
	}
	if len(result.Dialogs) > 0 {
		result.Executed = true
		result.Reasons = append(result.Reasons, "dialog")
		if result.ExecutedBy == "" {
			result.ExecutedBy = "dialog"
		}
	}
	if len(result.HookEvents) > 0 {
		result.Executed = true
		result.Reasons = append(result.Reasons, "dialog_hook")
		if result.ExecutedBy == "" {
			result.ExecutedBy = "dialog_hook"
		}
	}
	if len(result.Dialogs) > 0 || len(result.HookEvents) > 0 {
		result.ExecutedBy = "dialog"
	}
	for _, msg := range result.Console {
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "artex_xss") || strings.Contains(lower, "artex-xss") || strings.Contains(lower, "xss") || strings.Contains(lower, "alert(") {
			result.Executed = true
			if !containsString(result.Reasons, "console_marker") {
				result.Reasons = append(result.Reasons, "console_marker")
			}
			if result.ExecutedBy == "" {
				result.ExecutedBy = "console_marker"
			}
		}
	}
	for name, on := range result.Markers {
		if on {
			result.Executed = true
			if !containsString(result.Reasons, "window_marker") {
				result.Reasons = append(result.Reasons, "window_marker")
			}
			if result.ExecutedBy == "" {
				result.ExecutedBy = "window_marker:" + name
			}
		}
	}
	if result.VerifyJSTruthy != nil && *result.VerifyJSTruthy {
		result.Executed = true
		if !containsString(result.Reasons, "verify_js") {
			result.Reasons = append(result.Reasons, "verify_js")
		}
		if result.ExecutedBy == "" {
			result.ExecutedBy = "verify_js"
		}
	}
	if result.Executed && len(result.Reasons) > 0 {
		result.ExecutedBy = strings.Join(result.Reasons, "+")
	}
	return result, nil
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func (t *ToolSet) browserXSSVerify() actool.CoreTool {
	return readTool("browser_xss_verify",
		"启动本机 Chromium/Chrome/Edge 无头浏览器访问已构造的 XSS 载荷 URL，等待脚本执行并检测 alert/prompt/confirm 钩子、弹窗事件、窗口标记与可选 verify_js 表达式，返回 DOM 摘要和发出的请求，作为真实浏览器执行证据。浏览器不存在时明确报错，不伪造结果。",
		obj(map[string]any{
			"url":             str("已带入 XSS 载荷的完整 http(s) URL，由调用者按反射/存储型上下文构造"),
			"wait_ms":         intp("导航后等待脚本执行毫秒数，默认 1800，范围 200-10000"),
			"timeout_seconds": intp("整个浏览器运行超时秒数，默认 15，范围 3-45"),
			"verify_js":       str("可选：在页面中求值为真即判定 executed 的 JavaScript 表达式，例如 document.body.innerText.includes('ARTEX_XSS') 或 window.__artexXss === true"),
			"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "可选额外请求头，如 Cookie/Authorization"},
			"proxy":           str("可选 HTTP(S) 代理，例如 http://127.0.0.1:8788 让浏览器流量经过捕获代理"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var input browserXSSInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("参数无效：" + err.Error()), nil
			}
			parsed, err := url.Parse(strings.TrimSpace(input.URL))
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				return actool.Errorf("url 必须是有效的 http(s) URL"), nil
			}
			exe := findHeadlessBrowser()
			if exe == "" {
				return actool.Errorf("未找到 Chromium/Chrome/Edge；请安装浏览器或设置 ARTEX_BROWSER_PATH"), nil
			}
			res, err := verifyBrowserXSS(ctx, exe, input)
			if err != nil {
				return actool.Errorf("无头浏览器验证失败：" + err.Error()), nil
			}
			return jsonResult(res)
		})
}
