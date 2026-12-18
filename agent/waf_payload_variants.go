package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
)

type wafPayloadVariant struct {
	Name    string `json:"name"`
	Payload string `json:"payload"`
	Note    string `json:"note"`
}

type wafPayloadVariantsInput struct {
	Payload string `json:"payload"`
	Context string `json:"context"`
	Max     int    `json:"max"`
}

// wafPayloadVariants 生成编码/大小写/空白等价变形，供手工或流量工具对同一注入点复测。
// 每个变体都保留原语义词法，仅改变 WAF 规则容易漏掉的表层表示；是否生效必须以响应证据为准。
func buildWAFPayloadVariants(payload, contextName string, max int) []wafPayloadVariant {
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return nil
	}
	if max <= 0 {
		max = 12
	}
	if max > 40 {
		max = 40
	}
	contextName = strings.ToLower(strings.TrimSpace(contextName))
	out := make([]wafPayloadVariant, 0, max)
	seen := map[string]bool{}
	add := func(name, value, note string) {
		if len(out) >= max || value == "" || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, wafPayloadVariant{Name: name, Payload: value, Note: note})
	}
	add("original", payload, "原始载荷，作为响应差异基线")
	add("url_encode", url.QueryEscape(payload), "标准 URL 编码")
	upper := percentEscapeHex(payload, true)
	add("url_encode_upper_hex", upper, "URL 百分号转义使用大写十六进制")
	add("url_encode_double", url.QueryEscape(url.QueryEscape(payload)), "双重 URL 编码，适用于中间件二次解码")
	add("html_decimal_entities", htmlEntities(payload, false), "十进制 HTML 实体")
	add("html_hex_entities", htmlEntities(payload, true), "十六进制 HTML 实体")
	add("json_unicode_escape", jsonUnicodeEscape(payload, false), "JSON \\uXXXX 转义（大写 X）")
	add("json_unicode_escape_lower", jsonUnicodeEscape(payload, true), "JSON \\uXXXX 转义（小写十六进制）")
	add("js_unicode_escape", jsonUnicodeEscape(payload, true), "JavaScript 字符串中的 Unicode 转义表示")
	add("mixed_case", alternateCase(payload), "交替大小写，绕过大小写敏感关键字规则")
	toggle := []rune(payload)
	toggle[0] = unicode.ToUpper(toggle[0])
	add("toggle_case", string(toggle), "首字符大写")
	add("sql_inline_comments", inlineSQLComments(payload), "以 /**/ 替换空白，适用于 SQL 关键字之间")
	add("sql_keyword_case", sqlKeywordCase(payload), "SQL 关键字混写并插入注释")
	add("whitespace_tabs", strings.Join(strings.Fields(payload), "\t"), "以制表符替代连续空白")
	add("plus_for_space", strings.ReplaceAll(payload, " ", "+"), "表单上下文中以 + 表示空格")
	add("fullwidth_angle", strings.NewReplacer("<", "＜", ">", "＞").Replace(payload), "全角尖括号，测试后端正则归一化差异")
	if contextName == "json" {
		add("json_forward_slash", strings.ReplaceAll(payload, "/", `\/`), "JSON 字符串中的正斜杠转义")
	}
	return out
}

func percentEscapeHex(s string, upper bool) string {
	var b strings.Builder
	const hexUpper = "0123456789ABCDEF"
	const hexLower = "0123456789abcdef"
	alphabet := hexLower
	if upper {
		alphabet = hexUpper
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(alphabet[c>>4])
		b.WriteByte(alphabet[c&0x0f])
	}
	return b.String()
}

func htmlEntities(s string, hex bool) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<', '>', '"', '\'', '&':
			if hex {
				fmt.Fprintf(&b, "&#x%x;", r)
			} else {
				fmt.Fprintf(&b, "&#%d;", r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func jsonUnicodeEscape(s string, lower bool) string {
	var b strings.Builder
	format := `\u%04X`
	if lower {
		format = `\u%04x`
	}
	for _, r := range s {
		if r > 0xFFFF {
			r -= 0x10000
			fmt.Fprintf(&b, format, 0xD800+(r>>10))
			fmt.Fprintf(&b, format, 0xDC00+(r&0x3FF))
			continue
		}
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			b.WriteRune(r)
			continue
		}
		if r == ' ' {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, format, r)
	}
	return b.String()
}

func alternateCase(s string) string {
	var b strings.Builder
	upper := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			if upper {
				b.WriteRune(unicode.ToUpper(r))
			} else {
				b.WriteRune(unicode.ToLower(r))
			}
			upper = !upper
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func inlineSQLComments(s string) string {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return s
	}
	return strings.Join(fields, "/**/")
}

func sqlKeywordCase(s string) string {
	keywords := map[string]string{
		"select": "SeLeCt", "union": "UnIoN", "where": "WhErE", "and": "AnD", "or": "Or",
		"from": "FrOm", "order": "OrDeR", "by": "bY", "having": "HaViNg", "sleep": "SlEeP",
	}
	var b strings.Builder
	start := -1
	writeWord := func(end int) {
		if start < 0 {
			return
		}
		word := s[start:end]
		if replacement, ok := keywords[strings.ToLower(word)]; ok {
			b.WriteString(replacement)
		} else {
			b.WriteString(word)
		}
		start = -1
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			if start < 0 {
				start = i
			}
			continue
		}
		writeWord(i)
		b.WriteByte(c)
	}
	writeWord(len(s))
	return b.String()
}

func (t *ToolSet) wafPayloadVariants() actool.CoreTool {
	return readTool("waf_payload_variants",
		"把一段 XSS/SQLi/命令注入载荷生成多种 WAF 绕过候选变体（URL/HTML/Unicode 编码、大小写、注释、空白变形），返回 JSON。工具只生成变体，不发送请求；须逐个复测并保存响应证据。",
		obj(map[string]any{
			"payload": str("待变形的原始载荷，例如 <script>alert(1)</script> 或 ' UNION SELECT ..."),
			"context": str("可选注入上下文：auto/query/html/json/header/path，默认 auto"),
			"max":     intp("最多返回多少个变体，默认 12，范围 1-40"),
		}, "payload"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var input wafPayloadVariantsInput
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf("参数无效：" + err.Error()), nil
			}
			if strings.TrimSpace(input.Payload) == "" {
				return actool.Errorf("payload 不能为空"), nil
			}
			variants := buildWAFPayloadVariants(input.Payload, input.Context, input.Max)
			return jsonResult(map[string]any{
				"payload":  input.Payload,
				"context":  input.Context,
				"count":    len(variants),
				"variants": variants,
				"note":     "变体仅为候选，需在目标注入点验证实际执行或数据回显",
			})
		})
}
