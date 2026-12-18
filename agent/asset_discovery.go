package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/db"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

const (
	maxDiscoveryTextBytes       = 512 * 1024
	maxDiscoveryHostsPerOutput  = 128
	maxDirectAssetsPerOutput    = 10
	maxDiscoveryEvidencePerHost = 8
)

var (
	discoveryANSIRe  = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	requestLineRe    = regexp.MustCompile(`(?i)^\s*(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$`)
	requestURLRe     = regexp.MustCompile(`(?i)^\s*Request URL:\s*(\S+)\s*$`)
	headerKVRe       = regexp.MustCompile(`^\s*([A-Za-z0-9-]+)\s*:\s*(.*)$`)
	dnsRecordRe      = regexp.MustCompile(`(?i)\bIN\s+(A|AAAA|CNAME|NS|MX|SRV)\s+(.+)$`)
	dnsShortRecordRe = regexp.MustCompile(`(?i)^(A|AAAA|CNAME|NS|MX|SRV)\s+(.+)$`)
	certCNRe         = regexp.MustCompile(`(?i)\bCN\s*=\s*([a-z0-9._-]+)`)
	certDNSRe        = regexp.MustCompile(`(?i)\bDNS:([a-z0-9._-]+)`)
	hostLabelRe      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type discoveredAsset struct {
	Kind     string
	Host     string
	Root     string
	Evidence []string
}

// Third-party infrastructure is recorded as reference-only and never promoted
// into a task's scope automatically.
var discoveredPublicInfra = map[string]bool{
	"w3.org": true, "github.com": true, "githubusercontent.com": true,
	"google.com": true, "googleapis.com": true, "gstatic.com": true, "googleusercontent.com": true,
	"cloudflare.com": true, "cloudflareinsights.com": true, "jsdelivr.net": true, "unpkg.com": true,
	"cdnjs.cloudflare.com": true, "bootstrapcdn.com": true, "fontawesome.com": true, "jquery.com": true,
	"mozilla.org": true, "mozilla.net": true, "debian.org": true, "kali.org": true, "ubuntu.com": true,
	"python.org": true, "pypi.org": true, "nodejs.org": true, "npmjs.com": true, "npmmirror.com": true,
	"golang.org": true, "goproxy.cn": true, "sum.golang.org": true, "microsoft.com": true, "msn.com": true,
	"apple.com": true, "schema.org": true, "json-schema.org": true, "xmlsoap.org": true, "apache.org": true,
	"openssl.org": true, "example.com": true, "example.org": true, "example.net": true, "localhost.localdomain": true,
	"baidu.com": true, "qq.com": true, "jiathis.com": true, "bshare.cn": true, "kaipuyun.cn": true,
	"sina.com.cn": true, "weibo.com": true, "tanx.com": true, "cnzz.com": true, "umeng.com": true,
	"doubleclick.net": true, "googlesyndication.com": true, "googletagmanager.com": true, "facebook.net": true,
	"gravatar.com": true, "bootcss.com": true, "staticfile.org": true, "bytedance.com": true, "byteimg.com": true,
}

type hostExtractor struct {
	seen  map[string]int
	out   []discoveredAsset
	limit int
}

func newHostExtractor() *hostExtractor {
	return &hostExtractor{seen: map[string]int{}, limit: maxDiscoveryHostsPerOutput}
}

func (e *hostExtractor) addEvidence(host, kind, root, evidence string) {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" {
		evidence = "observed"
	}
	key := kind + ":" + host
	if idx, ok := e.seen[key]; ok {
		ev := &e.out[idx]
		for _, existing := range ev.Evidence {
			if existing == evidence {
				return
			}
		}
		if len(ev.Evidence) < maxDiscoveryEvidencePerHost {
			ev.Evidence = append(ev.Evidence, evidence)
		}
		return
	}
	if len(e.out) >= e.limit {
		return
	}
	e.seen[key] = len(e.out)
	e.out = append(e.out, discoveredAsset{Kind: kind, Host: host, Root: root, Evidence: []string{evidence}})
}

func (e *hostExtractor) addHost(raw, evidence string) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "\"'<>()[]{}.,;")
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return
	}
	if ip := net.ParseIP(raw); ip != nil {
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return
		}
		e.addEvidence(ip.String(), "ip", "", evidence)
		return
	}
	host := strings.ToLower(strings.TrimSuffix(raw, "."))
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "_/:@\\ \t\r\n?#[]") {
		return
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return
	}
	for _, label := range labels {
		if !hostLabelRe.MatchString(label) {
			return
		}
	}
	ps, icann := publicsuffix.PublicSuffix(host)
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || ps == "" || !icann || root == "" || host == ps {
		return
	}
	e.addEvidence(host, "domain", root, evidence)
}

func (e *hostExtractor) addURL(raw, evidence string) {
	raw = strings.TrimSpace(strings.Trim(raw, "\"'<>`"))
	raw = strings.TrimRight(raw, ".,;:!?)]}>")
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return
	}
	if u.User != nil {
		return
	}
	e.addHost(u.Hostname(), evidence)
}

func (e *hostExtractor) addHostHeader(raw, evidence string) {
	raw = strings.TrimSpace(strings.Trim(raw, "\"'"))
	if raw == "" || strings.ContainsAny(raw, "/\\ \t\r\n") {
		return
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return
		}
		raw = host
	}
	e.addHost(strings.Trim(raw, "[]"), evidence)
}

func (e *hostExtractor) parseCSP(value, evidence string) {
	for _, token := range strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || r == ';' || r == ','
	}) {
		token = strings.Trim(strings.TrimSpace(token), "\"'")
		lower := strings.ToLower(token)
		if token == "" || token == "*" || strings.HasPrefix(lower, "'") || strings.HasPrefix(lower, "nonce-") ||
			strings.HasPrefix(lower, "sha256-") || strings.HasPrefix(lower, "sha384-") || strings.HasPrefix(lower, "sha512-") ||
			strings.ContainsAny(token, "()") {
			continue
		}
		if strings.Contains(token, "://") || strings.HasPrefix(token, "//") {
			if strings.HasPrefix(token, "//") {
				token = "https:" + token
			}
			u, err := url.Parse(token)
			if err == nil {
				e.addHost(strings.TrimPrefix(u.Hostname(), "*."), evidence)
			}
			continue
		}
		if strings.HasSuffix(token, ":") {
			continue
		}
		token = strings.TrimPrefix(token, "*.")
		if strings.Contains(token, "/") {
			u, err := url.Parse("https://" + token)
			if err == nil {
				e.addHost(u.Hostname(), evidence)
			}
			continue
		}
		e.addHost(token, evidence)
	}
}

func (e *hostExtractor) collectJSONURLValues(v any, depth int, evidence string) {
	if depth > 10 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			if lk == "url" || lk == "urls" || lk == "endpoint" {
				collectStrings(val, func(s string) { e.addURL(s, evidence) })
				continue
			}
			e.collectJSONURLValues(val, depth+1, evidence)
		}
	case []any:
		for _, item := range x {
			e.collectJSONURLValues(item, depth+1, evidence)
		}
	}
}

func collectStrings(v any, fn func(string)) {
	switch x := v.(type) {
	case string:
		fn(x)
	case []any:
		for _, item := range x {
			collectStrings(item, fn)
		}
	}
}

func (e *hostExtractor) parseReportValue(value, evidence string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	var parsed any
	if err := json.Unmarshal([]byte(value), &parsed); err != nil {
		return
	}
	e.collectJSONURLValues(parsed, 0, evidence)
}

func (e *hostExtractor) walkHeaderMap(v any, depth int, evidencePrefix string) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "host", ":authority":
				if s, ok := val.(string); ok {
					e.addHostHeader(s, evidencePrefix+lk)
				}
			case "location", "content-location":
				if s, ok := val.(string); ok {
					e.addURL(s, evidencePrefix+lk)
				}
			case "content-security-policy", "content-security-policy-report-only":
				if s, ok := val.(string); ok {
					e.parseCSP(s, evidencePrefix+lk)
				}
			case "report-to", "nel":
				if s, ok := val.(string); ok {
					e.parseReportValue(s, evidencePrefix+lk)
				}
			default:
				e.walkHeaderMap(val, depth+1, evidencePrefix)
			}
		}
	case []any:
		for _, item := range x {
			e.walkHeaderMap(item, depth+1, evidencePrefix)
		}
	}
}

func (e *hostExtractor) walkJSON(v any, depth int) {
	if depth > 14 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(strings.TrimSpace(k))
			switch lk {
			case "header", "headers", "request_header", "request_headers", "response_header", "response_headers":
				e.walkHeaderMap(val, depth+1, "json_header:")
			case "content-security-policy", "content-security-policy-report-only":
				if s, ok := val.(string); ok {
					e.parseCSP(s, "json:csp")
				}
			case "report-to", "report_to", "nel":
				if s, ok := val.(string); ok {
					e.parseReportValue(s, "json:report-to")
				}
			case "url", "request_url", "response_url", "redirect_url":
				if s, ok := val.(string); ok {
					e.addURL(s, "json:"+lk)
				}
			default:
				e.walkJSON(val, depth+1)
			}
		}
	case []any:
		for _, item := range x {
			e.walkJSON(item, depth+1)
		}
	}
}

func (e *hostExtractor) parseDNSLine(line string) {
	var recordType, rest string
	if m := dnsRecordRe.FindStringSubmatch(line); m != nil {
		recordType, rest = strings.ToUpper(m[1]), strings.TrimSpace(m[2])
	} else if m := dnsShortRecordRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
		recordType, rest = strings.ToUpper(m[1]), strings.TrimSpace(m[2])
	} else {
		return
	}
	fields := strings.Fields(strings.Trim(rest, ".,;"))
	if len(fields) == 0 {
		return
	}
	evidence := "dns:" + recordType
	switch recordType {
	case "A", "AAAA":
		ip := net.ParseIP(strings.Trim(fields[0], ".,;"))
		if ip == nil {
			return
		}
		if recordType == "A" && ip.To4() == nil || recordType == "AAAA" && ip.To4() != nil {
			return
		}
		e.addHost(ip.String(), evidence)
	case "CNAME", "NS":
		e.addHost(strings.Trim(fields[0], ".,;"), evidence)
	case "MX", "SRV":
		for i := len(fields) - 1; i >= 0; i-- {
			candidate := strings.Trim(fields[i], ".,;")
			if candidate == "" || net.ParseIP(candidate) != nil {
				continue
			}
			before := len(e.out)
			e.addHost(candidate, evidence)
			if len(e.out) > before {
				break
			}
		}
	}
}

func looksLikeHTML(text string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(text))
	return strings.HasPrefix(trimmed, "<") || strings.Contains(trimmed, "<!doctype html") ||
		strings.Contains(trimmed, "<html") || strings.Contains(trimmed, "<body")
}

// Source listings, patches and stack traces can contain lines such as
// "Host: ..." or "Location: ..." without being HTTP messages. Skip them as a
// whole instead of trying to interpret code as protocol headers.
func looksLikeSourceOrTrace(text string) bool {
	prefixes := []string{
		"function ", "async function ", "const ", "let ", "var ", "class ", "import ", "export ",
		"(function", "(()", "!function", "package main", "#include ", "<?php", "#!/",
		"diff --git", "--- ", "+++ ", "@@", "traceback (most recent call last)", "panic:", "goroutine ",
	}
	for _, rawLine := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		lower := strings.ToLower(trimmed)
		for _, prefix := range prefixes {
			if strings.HasPrefix(lower, prefix) {
				return true
			}
		}
		return false
	}
	return false
}

func (e *hostExtractor) parseHTML(text string) {
	if !looksLikeHTML(text) {
		return
	}
	z := xhtml.NewTokenizer(strings.NewReader(text))
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			return
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			token := z.Token()
			tag := strings.ToLower(token.Data)
			switch tag {
			case "a", "script", "link", "img", "iframe", "form", "source", "video", "audio", "input", "meta":
			default:
				continue
			}
			for _, attr := range token.Attr {
				key := strings.ToLower(attr.Key)
				switch key {
				case "href", "src", "action", "poster", "data":
					e.addURL(attr.Val, "html:"+tag+"["+key+"]")
				}
			}
		}
	}
}

// extractDiscoveredAssets only consumes explicit structured locations. It never
// scans arbitrary prose, JavaScript bodies, JSON keys, env vars or stack traces for
// dotted tokens.
func extractDiscoveredAssets(text string) []discoveredAsset {
	if len(text) > maxDiscoveryTextBytes {
		text = text[:maxDiscoveryTextBytes]
	}
	text = strings.ToValidUTF8(text, "")
	text = discoveryANSIRe.ReplaceAllString(text, "")
	ext := newHostExtractor()
	if looksLikeSourceOrTrace(text) {
		return ext.out
	}
	inCertSAN := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := requestLineRe.FindStringSubmatch(line); m != nil {
			ext.addURL(m[1], "http_request_line")
		}
		if m := requestURLRe.FindStringSubmatch(line); m != nil {
			ext.addURL(m[1], "http_request_url")
		}
		if m := headerKVRe.FindStringSubmatch(line); m != nil {
			name := strings.ToLower(m[1])
			value := strings.TrimSpace(m[2])
			switch name {
			case "host", ":authority":
				ext.addHostHeader(value, "header:"+name)
			case "location", "content-location":
				ext.addURL(value, "header:"+name)
			case "content-security-policy", "content-security-policy-report-only":
				ext.parseCSP(value, "header:"+name)
			case "report-to", "nel":
				ext.parseReportValue(value, "header:"+name)
			}
		}
		ext.parseDNSLine(line)
		lower := strings.ToLower(trimmed)
		isCertsSANLine := strings.Contains(lower, "subject alternative name") || strings.HasPrefix(lower, "dns names:")
		if isCertsSANLine {
			inCertSAN = true
		} else if inCertSAN && trimmed != "" && !strings.HasPrefix(trimmed, "DNS:") {
			inCertSAN = false
		}
		if strings.HasPrefix(lower, "subject") {
			for _, m := range certCNRe.FindAllStringSubmatch(line, -1) {
				ext.addHost(m[1], "cert:cn")
			}
		}
		if isCertsSANLine || inCertSAN && strings.HasPrefix(trimmed, "DNS:") {
			for _, m := range certDNSRe.FindAllStringSubmatch(line, -1) {
				ext.addHost(m[1], "cert:san")
			}
		}
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			ext.walkJSON(parsed, 0)
		}
	}
	ext.parseHTML(text)
	return ext.out
}

func classifyDiscoveredAsset(asset discoveredAsset, scopes []db.TaskScope) string {
	if asset.Kind == "ip" {
		ip := net.ParseIP(asset.Host)
		if ip == nil {
			return "external"
		}
		for _, scope := range scopes {
			if scope.Kind != "ip" && scope.Kind != "cidr" {
				continue
			}
			_, network, err := net.ParseCIDR(scope.Net)
			if err == nil && network.Contains(ip) {
				return "in_scope"
			}
		}
		return "cross_root"
	}
	if asset.Kind != "domain" {
		return "external"
	}
	for _, scope := range scopes {
		if scope.Kind != "root_domain" && scope.Kind != "subdomain" {
			continue
		}
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scope.Domain), "."))
		if domain == "" {
			continue
		}
		if asset.Host == domain || strings.HasSuffix(asset.Host, "."+domain) {
			return "in_scope"
		}
	}
	if discoveredPublicInfra[asset.Root] {
		return "external"
	}
	return "cross_root"
}

type assetDiscovery struct {
	ts   *ToolSet
	mu   sync.Mutex
	seen map[string]bool
}

type assetDiscoveryTool struct {
	actool.CoreTool
	discovery *assetDiscovery
}

func trafficIDFromToolInput(toolName string, in json.RawMessage) string {
	if !strings.Contains(strings.ToLower(toolName), "traffic") || len(in) == 0 {
		return ""
	}
	var fields map[string]any
	if err := json.Unmarshal(in, &fields); err != nil {
		return ""
	}
	for _, key := range []string{"traffic_id", "exchange_id", "flow_id", "request_id", "id"} {
		if v, ok := fields[key]; ok {
			switch t := v.(type) {
			case string:
				return strings.TrimSpace(t)
			case float64:
				return fmt.Sprintf("%.0f", t)
			}
		}
	}
	return ""
}

func (a *assetDiscoveryTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	result, err := a.CoreTool.Call(ctx, in, tc)
	if err != nil || result.IsError || a.discovery == nil {
		return result, err
	}
	if text := result.Flatten(); text != "" {
		step := ""
		if tc != nil {
			step = tc.ToolUseID
		}
		a.discovery.observe(a.CoreTool.Name(), text, step, trafficIDFromToolInput(a.CoreTool.Name(), in))
	}
	return result, nil
}

// wrapToolsWithAssetDiscovery only wraps worker tools that are not already
// responsible for explicitly persisting their own assets.
func (t *ToolSet) wrapToolsWithAssetDiscovery(tools []actool.CoreTool) []actool.CoreTool {
	if t == nil || t.as == nil || t.taskID <= 0 {
		return tools
	}
	discovery := &assetDiscovery{ts: t, seen: map[string]bool{}}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		switch tool.Name() {
		case "insert_assets", "browser_xss_verify":
			out = append(out, tool)
		default:
			out = append(out, &assetDiscoveryTool{CoreTool: tool, discovery: discovery})
		}
	}
	return out
}

func (a *assetDiscovery) observe(toolName, text, step, trafficID string) {
	found := extractDiscoveredAssets(text)
	if len(found) == 0 {
		return
	}
	ts := a.ts
	scopes, err := ts.as.ListTaskScope(ts.taskID)
	if err != nil {
		log.Printf("[asset-discovery] 读取任务范围失败，跳过自动抽取: %v", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	relations := make([]string, len(found))
	inScopeCount := 0
	for i, asset := range found {
		relations[i] = classifyDiscoveredAsset(asset, scopes)
		// The cap applies to newly persisted hosts in this output; repeats of
		// already-seen in-scope hosts must not downgrade a small new batch.
		if relations[i] == "in_scope" && !a.seen[asset.Kind+":"+asset.Host] {
			inScopeCount++
		}
	}
	var sourceNode *int64
	if ts.ownerNode > 0 {
		node := ts.ownerNode
		sourceNode = &node
	}
	for i, asset := range found {
		key := asset.Kind + ":" + asset.Host
		if a.seen[key] {
			continue
		}
		a.seen[key] = true
		relation := relations[i]
		summary := fmt.Sprintf("工具 %s 响应自动提取（%s）", toolName, strings.Join(asset.Evidence, ", "))
		if relation != "in_scope" || inScopeCount > maxDirectAssetsPerOutput {
			if relation == "in_scope" && inScopeCount > maxDirectAssetsPerOutput {
				summary = fmt.Sprintf("工具 %s 单次输出发现 %d 个范围内主机，超过阈值 %d，降级为候选（%s）", toolName, inScopeCount, maxDirectAssetsPerOutput, strings.Join(asset.Evidence, ", "))
			}
			if err := ts.as.RecordAssetCandidate(ts.taskID, asset.Kind, asset.Host, asset.Root, relation, asset.Evidence, toolName, step, trafficID); err != nil {
				log.Printf("[asset-discovery] 记录候选 %s 失败: %v", asset.Host, err)
				delete(a.seen, key)
			}
			continue
		}
		id, created, err := ts.as.RecordAutoExtractedAsset(ts.taskID, asset.Kind, asset.Host, toolName, step, trafficID, summary, sourceNode)
		if errors.Is(err, db.ErrAutoScopeNotAllowed) {
			if candidateErr := ts.as.RecordAssetCandidate(ts.taskID, asset.Kind, asset.Host, asset.Root, "cross_root", asset.Evidence, toolName, step, trafficID); candidateErr != nil {
				log.Printf("[asset-discovery] 记录候选 %s 失败: %v", asset.Host, candidateErr)
				delete(a.seen, key)
			}
			continue
		}
		if err != nil {
			log.Printf("[asset-discovery] 写入工具 %s 发现的资产 %s 失败: %v", toolName, asset.Host, err)
			delete(a.seen, key)
			continue
		}
		ts.anchorOwner(id)
		if created {
			ts.writes.Assets++
		}
	}
}
