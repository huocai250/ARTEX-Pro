package evidence

import (
	"context"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/wpsec/ARTEX-local/db"
)

var (
	autoURLRe      = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `）)\]}]+`)
	autoPathRe     = regexp.MustCompile(`(?:^|[\s"'=(,;:])(/[A-Za-z0-9_\-./?=&%]{3,})`)
	autoDomainRe   = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	autoTokenRe    = regexp.MustCompile(`[A-Za-z0-9_<>:/=(){}.\[\]$%&?+@!,'-]{8,160}`)
	autoQuotedRe   = regexp.MustCompile("[`\"「【']([^`\"」】'\\n]{6,160})[`\"」】']")
	autoStaticExts = map[string]bool{
		"css": true, "js": true, "mjs": true, "map": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
		"svg": true, "ico": true, "woff": true, "woff2": true, "ttf": true, "eot": true, "pdf": true,
		"zip": true, "gz": true, "tar": true, "rar": true, "mp4": true, "webp": true, "xml": true, "txt": true,
		"html": true, "htm": true, "jsp": true, "php": true, "asp": true, "aspx": true, "json": true,
		"go": true, "py": true, "sh": true, "md": true, "exe": true, "dll": true, "so": true,
	}
)

func cleanAutoToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `.,;:，。；：、）)]}"'`)
	if strings.HasSuffix(s, "%29") || strings.HasSuffix(s, "%22") {
		return s
	}
	return s
}

func extractAutoURLs(text string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, raw := range autoURLRe.FindAllString(text, -1) {
		u := cleanAutoToken(raw)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

func extractAutoPaths(text string) []string {
	cands := []string{}
	for _, raw := range autoURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(cleanAutoToken(raw)); err == nil && u.Path != "" && u.Path != "/" {
			cands = append(cands, u.RequestURI())
		}
	}
	for _, m := range autoPathRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			cands = append(cands, cleanAutoToken(m[1]))
		}
	}
	out, seen := []string{}, map[string]bool{}
	for _, p := range cands {
		p = strings.TrimSpace(p)
		if len(p) < 4 || strings.HasPrefix(p, "//") || seen[p] || strings.ContainsAny(p, " \t\n") {
			continue
		}
		base := strings.ToLower(path.Ext(strings.SplitN(p, "?", 2)[0]))
		if autoStaticExts[strings.TrimPrefix(base, ".")] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func extractAutoDomains(text string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, m := range autoDomainRe.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		d := strings.ToLower(strings.TrimSuffix(m[1], "."))
		parts := strings.Split(d, ".")
		tld := parts[len(parts)-1]
		if len(tld) < 2 || len(tld) > 24 || autoStaticExts[tld] || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func escapeAutoLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// autoMatchRefs picks only traffic explicitly named by a URL, request path or
// host in the finding's own text. A missing match is left unbound rather than
// guessing the latest exchange on the target.
func (s *Store) autoMatchRefs(ctx context.Context, in db.RecordFindingInput) []db.TrafficRef {
	if s == nil || s.Traffic == nil || s.Traffic.DB() == nil {
		return nil
	}
	text := strings.Join([]string{in.Name, in.Summary, in.Evidence, in.Counterevidence}, "\n")
	qdb := s.Traffic.DB()
	seen := map[string]bool{}
	refs := []db.TrafficRef{}
	add := func(id, source string, status int) {
		if len(refs) >= 3 || seen[id] || status < 200 || status >= 500 {
			return
		}
		role := "supporting"
		if len(refs) == 0 {
			role = "proof"
		}
		seen[id] = true
		refs = append(refs, db.TrafficRef{TrafficID: id, Role: role, Note: "自动匹配证据文本中的" + source})
	}
	query := func(q string, args ...any) [][4]any {
		rows, err := qdb.QueryContext(ctx, q, args...)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var out [][4]any
		for rows.Next() && len(out) < 30 {
			var id, u, ct string
			var status int
			if err := rows.Scan(&id, &u, &status, &ct); err != nil {
				continue
			}
			out = append(out, [4]any{id, u, status, ct})
		}
		return out
	}
	// 1. Exact full URL match.
	for _, u := range extractAutoURLs(text) {
		for _, row := range query(`SELECT id,url,status,content_type FROM exchanges WHERE url=? ORDER BY ts DESC LIMIT 5`, u) {
			status, _ := row[2].(int)
			add(row[0].(string), " URL("+u+")", status)
		}
		if len(refs) >= 3 {
			break
		}
	}
	// 2. Path match; verify the parsed path so /api does not match /apidocs.
	if len(refs) < 3 {
		for _, cand := range extractAutoPaths(text) {
			base, rawQuery, hasQuery := strings.Cut(cand, "?")
			for _, row := range query(`SELECT id,url,status,content_type FROM exchanges WHERE url LIKE ? ESCAPE '\' ORDER BY ts DESC LIMIT 30`, "%"+escapeAutoLike(base)+"%") {
				u := row[1].(string)
				parsed, err := url.Parse(u)
				if err != nil || parsed.Path != base || (hasQuery && parsed.RawQuery != rawQuery) {
					continue
				}
				ct := strings.ToLower(row[3].(string))
				if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") || strings.Contains(ct, "javascript") || strings.Contains(ct, "css") {
					continue
				}
				add(row[0].(string), " 路径("+cand+")", row[2].(int))
				if len(refs) >= 3 {
					break
				}
			}
			if len(refs) >= 3 {
				break
			}
		}
	}
	// 3. Host fallback prefers a recent readable response.
	if len(refs) < 3 {
		for _, d := range extractAutoDomains(text) {
			for _, row := range query(`SELECT id,url,status,content_type FROM exchanges WHERE host=? ORDER BY ts DESC LIMIT 10`, d) {
				ct := strings.ToLower(row[3].(string))
				if !(strings.Contains(ct, "json") || strings.Contains(ct, "html") || strings.Contains(ct, "text") || strings.Contains(ct, "xml") || strings.Contains(ct, "javascript")) {
					continue
				}
				add(row[0].(string), " 主机("+d+")", row[2].(int))
				if len(refs) >= 3 {
					break
				}
			}
			if len(refs) >= 3 {
				break
			}
		}
	}
	return refs
}

// autoQuotes derives structured quotes only when a distinctive token from the
// author's evidence appears verbatim in the matched snapshot body. This lets a
// finding reach the matched state without inventing a quote; no overlap leaves
// it not_assessed for manual review.
func (s *Store) autoQuotes(ctx context.Context, in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence) []db.FindingEvidenceQuote {
	if len(prepared) == 0 || len(in.EvidenceQuotes) > 0 {
		return in.EvidenceQuotes
	}
	text := strings.Join([]string{in.Summary, in.Evidence, in.Counterevidence}, "\n")
	candidates, seen := []string{}, map[string]bool{}
	addCand := func(t string) {
		t = strings.TrimSpace(t)
		if utf8.RuneCountInString(t) < 8 || utf8.RuneCountInString(t) > 300 || seen[t] {
			return
		}
		seen[t] = true
		candidates = append(candidates, t)
	}
	for _, m := range autoQuotedRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			addCand(m[1])
		}
	}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if len(ln) >= 8 && len(ln) <= 300 {
			addCand(ln)
		}
	}
	for _, m := range autoTokenRe.FindAllString(text, -1) {
		if strings.ContainsAny(m, "0123456789<>=/(){}[]$%&@!,'-") && !strings.HasPrefix(strings.ToLower(m), "http") {
			addCand(m)
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return len(candidates[i]) > len(candidates[j]) })
	quotes := make([]db.FindingEvidenceQuote, 0, 2)
	for _, item := range prepared {
		if len(quotes) >= 2 || (item.Ref.Role != "proof" && item.Ref.Role != "verification") {
			continue
		}
		if err := ctx.Err(); err != nil {
			break
		}
		for _, side := range []string{"response", "request"} {
			body, errMsg := s.readQuoteBody(item.Snapshot, side)
			if errMsg != "" || len(body) == 0 {
				continue
			}
			haystack := string(body)
			found := ""
			for _, cand := range candidates {
				if strings.Contains(haystack, cand) {
					found = cand
					break
				}
			}
			if found != "" {
				quotes = append(quotes, db.FindingEvidenceQuote{TrafficID: item.Snapshot.SourceTrafficID, SnapshotID: item.Snapshot.ID, Side: side, Quote: found})
				break
			}
		}
	}
	return quotes
}
