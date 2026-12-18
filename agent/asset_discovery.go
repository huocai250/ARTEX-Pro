package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/wpsec/ARTEX-local/db"
	"golang.org/x/net/publicsuffix"
)

const maxDiscoveryTextBytes = 512 * 1024

var (
	discoveryURLRe    = regexp.MustCompile(`(?i)https?://[^\s<>"'` + "`" + `]+`)
	discoveryDomainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,23}\b`)
	discoveryIPRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	discoveryANSIRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
)

type discoveredAsset struct {
	Kind string
	Host string
}

var discoveredPublicInfra = map[string]bool{
	"w3.org": true, "github.com": true, "githubusercontent.com": true,
	"google.com": true, "googleapis.com": true, "gstatic.com": true, "cloudflare.com": true,
	"jsdelivr.net": true, "unpkg.com": true, "cdnjs.cloudflare.com": true, "bootstrapcdn.com": true,
	"fontawesome.com": true, "jquery.com": true, "mozilla.org": true, "mozilla.net": true,
	"debian.org": true, "kali.org": true, "ubuntu.com": true, "python.org": true, "pypi.org": true,
	"nodejs.org": true, "npmjs.com": true, "npmmirror.com": true, "golang.org": true,
	"goproxy.cn": true, "sum.golang.org": true, "microsoft.com": true, "msn.com": true,
	"apple.com": true, "schema.org": true, "json-schema.org": true, "xmlsoap.org": true,
	"apache.org": true, "openssl.org": true, "example.com": true, "example.org": true,
	"example.net": true, "localhost.localdomain": true,
}

var discoveredFileSuffixes = map[string]bool{
	"sh": true, "go": true, "py": true, "js": true, "ts": true, "json": true, "yml": true,
	"yaml": true, "md": true, "txt": true, "html": true, "htm": true, "css": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "webp": true, "pdf": true,
	"zip": true, "gz": true, "tar": true, "exe": true, "dll": true, "log": true, "env": true,
	"conf": true, "cfg": true, "ini": true, "toml": true, "xml": true, "csv": true, "sql": true,
	"db": true, "lock": true, "map": true, "wasm": true, "php": true, "asp": true, "aspx": true,
	"jsp": true, "bat": true, "ps1": true, "cmd": true, "rs": true, "java": true, "c": true,
	"h": true, "cpp": true, "hpp": true, "rb": true, "pl": true, "lua": true, "vue": true,
	"jsx": true, "tsx": true, "scss": true, "less": true, "eot": true, "woff": true,
	"woff2": true, "ttf": true, "otf": true, "mp4": true, "mp3": true,
}

// extractDiscoveredAssets 从工具响应文本中提取域名/子域与 IP。只做保守的格式校验和
// 公共基础设施去噪；真实内网地址、非标准端口对应的主机都会保留，交由后续范围与指纹阶段判断。
func extractDiscoveredAssets(text string) []discoveredAsset {
	if len(text) > maxDiscoveryTextBytes {
		text = text[:maxDiscoveryTextBytes]
	}
	text = strings.ToValidUTF8(text, "")
	text = discoveryANSIRe.ReplaceAllString(text, "")
	seen := map[string]bool{}
	out := make([]discoveredAsset, 0, 16)
	addHost := func(raw string) {
		if len(out) >= 64 {
			return
		}
		raw = strings.TrimSpace(strings.TrimSuffix(raw, "."))
		if raw == "" || len(raw) > 253 {
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
				return
			}
			key := "ip:" + ip.String()
			if !seen[key] {
				seen[key] = true
				out = append(out, discoveredAsset{Kind: "ip", Host: ip.String()})
			}
			return
		}
		host := strings.ToLower(raw)
		if strings.ContainsAny(host, " /\\:@") {
			return
		}
		labels := strings.Split(host, ".")
		if len(labels) < 2 || labels[len(labels)-1] == "" {
			return
		}
		if discoveredFileSuffixes[labels[len(labels)-1]] {
			return
		}
		root := ""
		if eroot, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			root = eroot
		} else {
			tld := labels[len(labels)-1]
			switch tld {
			case "local", "internal", "lan", "corp", "intranet", "home", "test":
				root = host
			default:
				return
			}
		}
		if discoveredPublicInfra[root] || discoveredPublicInfra[host] {
			return
		}
		key := "domain:" + host
		if !seen[key] {
			seen[key] = true
			out = append(out, discoveredAsset{Kind: "domain", Host: host})
		}
	}
	for _, rawURL := range discoveryURLRe.FindAllString(text, 128) {
		trimmed := strings.TrimRight(rawURL, `.,;:!?)]}>'`)
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		addHost(parsed.Hostname())
	}
	for _, host := range discoveryDomainRe.FindAllString(text, 128) {
		addHost(host)
	}
	for _, host := range discoveryIPRe.FindAllString(text, 64) {
		addHost(host)
	}
	return out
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

func (a *assetDiscoveryTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	result, err := a.CoreTool.Call(ctx, in, tc)
	if err != nil || result.IsError || a.discovery == nil {
		return result, err
	}
	if text := result.Flatten(); text != "" {
		a.discovery.observe(a.CoreTool.Name(), text)
	}
	return result, nil
}

// wrapToolsWithAssetDiscovery 只包装 Worker 实际拿到的工具（含 MCP/skill/host 工具），
// 在响应返回模型前把新主机直接写入资产库和任务范围，避免仅停留在文字报告里。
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
			// 显式登记与浏览器验证工具自己负责持久化，避免把入参或页面自述重复登记。
			out = append(out, tool)
		default:
			out = append(out, &assetDiscoveryTool{CoreTool: tool, discovery: discovery})
		}
	}
	return out
}

func (a *assetDiscovery) observe(toolName, text string) {
	found := extractDiscoveredAssets(text)
	if len(found) == 0 {
		return
	}
	ts := a.ts
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, asset := range found {
		key := asset.Kind + ":" + asset.Host
		if a.seen[key] {
			continue
		}
		a.seen[key] = true
		var id int64
		var err error
		switch asset.Kind {
		case "ip":
			id, err = ts.as.UpsertIP(db.UpsertIPReq{IP: asset.Host, TaskID: ts.taskID})
			if err == nil {
				err = ts.as.AddAutoScope(ts.taskID, "ip", "", "", asset.Host)
			}
		default:
			id, err = ts.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: asset.Host, TaskID: ts.taskID})
			if err == nil {
				err = ts.as.AddAutoScope(ts.taskID, "subdomain", asset.Host, "", "")
			}
		}
		if err != nil {
			log.Printf("[asset-discovery] 写入工具 %s 发现的资产 %s 失败: %v", toolName, asset.Host, err)
			delete(a.seen, key)
			continue
		}
		var sourceNode *int64
		if ts.ownerNode > 0 {
			node := ts.ownerNode
			sourceNode = &node
		}
		summary := fmt.Sprintf("工具 %s 响应自动发现", toolName)
		if err := ts.as.SetTaskAssetSource(ts.taskID, id, "agent", summary, sourceNode); err != nil {
			log.Printf("[asset-discovery] 记录资产 %s 来源失败: %v", asset.Host, err)
		}
		ts.anchorOwner(id)
		ts.writes.Assets++
	}
}
