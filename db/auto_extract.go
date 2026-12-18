package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

var (
	ErrAutoScopeNotAllowed    = errors.New("auto-extracted host is outside task scope")
	ErrAssetCandidateNotFound = errors.New("asset candidate not found")
	ErrAssetCandidateState    = errors.New("asset candidate cannot be changed in its current state")
)

// AssetCandidate is a host observed in tool output that needs explicit review
// before becoming a task asset (cross-root hosts, overflow, or external links).
type AssetCandidate struct {
	ID            int64    `json:"id"`
	TaskID        int64    `json:"task_id"`
	Kind          string   `json:"kind"`
	Host          string   `json:"host"`
	RootDomain    string   `json:"root_domain,omitempty"`
	Relation      string   `json:"relation"`
	Status        string   `json:"status"`
	Evidence      []string `json:"evidence"`
	Source        string   `json:"source"`
	CreatedByStep string   `json:"created_by_step,omitempty"`
	TrafficID     string   `json:"traffic_id,omitempty"`
	FirstSeen     string   `json:"first_seen"`
	ReviewedAt    string   `json:"reviewed_at,omitempty"`
	UpdatedAt     string   `json:"updated_at"`
}

type AssetRollbackResult struct {
	Detached          int `json:"detached"`
	Deleted           int `json:"deleted"`
	ScopesDeleted     int `json:"scopes_deleted"`
	CandidatesDeleted int `json:"candidates_deleted"`
}

func (s *AssetStore) withScopedTx(fn func(*AssetStore) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	scoped := &AssetStore{db: s.db, company: s.company, tx: tx}
	if err := fn(scoped); err != nil {
		return err
	}
	return tx.Commit()
}

func clipProvenanceValue(v string, maxRunes int) string {
	v = strings.TrimSpace(v)
	if utf8.RuneCountInString(v) <= maxRunes {
		return v
	}
	return string([]rune(v)[:maxRunes])
}

func validAutoHost(kind, host string) (string, string, string, error) {
	host = strings.TrimSpace(host)
	if kind == "ip" {
		ip := net.ParseIP(host)
		if ip == nil {
			return "", "", "", fmt.Errorf("invalid extracted IP %q", host)
		}
		return ip.String(), "", ipToHostCIDR(ip.String()), nil
	}
	if kind != "domain" {
		return "", "", "", fmt.Errorf("unsupported auto-extracted asset kind %q", kind)
	}
	if host != strings.ToLower(host) || strings.HasSuffix(host, ".") || strings.ContainsAny(host, "_/:@ ") {
		return "", "", "", fmt.Errorf("invalid extracted host %q", host)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", "", "", fmt.Errorf("invalid extracted domain label %q", host)
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", "", "", fmt.Errorf("invalid extracted domain %q", host)
			}
		}
	}
	if len(host) > 253 {
		return "", "", "", fmt.Errorf("invalid extracted domain length %q", host)
	}
	ps, icann := publicsuffix.PublicSuffix(host)
	root, rootErr := publicsuffix.EffectiveTLDPlusOne(host)
	if ps == "" || !icann || rootErr != nil || root == "" || host == ps {
		return "", "", "", fmt.Errorf("invalid extracted domain suffix %q", host)
	}
	return host, root, "", nil
}

// RecordAutoExtractedAsset adds an in-scope host observed in tool output as an
// unverified asset. It deliberately avoids UpsertSubdomain's implicit root/IP
// side effects so rollback can remove exactly what this step introduced.
func (s *AssetStore) RecordAutoExtractedAsset(taskID int64, kind, host, toolName, step, trafficID, summary string, sourceNode *int64) (assetID int64, created bool, err error) {
	step = clipProvenanceValue(step, 200)
	trafficID = clipProvenanceValue(trafficID, 200)
	summary = clipProvenanceValue(summary, MaxTaskAssetSummaryRunes)
	host, root, hostCIDR, err := validAutoHost(kind, host)
	if err != nil {
		return 0, false, err
	}
	if taskID <= 0 {
		return 0, false, fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	err = s.withScopedTx(func(scoped *AssetStore) error {
		var allowed bool
		if kind == "ip" {
			err = scoped.tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND kind IN ('ip','cidr') AND net >>= $2::inet)`, taskID, host).Scan(&allowed)
		} else {
			err = scoped.tx.QueryRow(`
SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND (
    (kind='root_domain' AND ($2=domain OR $2 LIKE '%.' || domain))
 OR (kind='subdomain' AND domain=$2)
))`, taskID, host).Scan(&allowed)
		}
		if err != nil {
			return err
		}
		if !allowed {
			return ErrAutoScopeNotAllowed
		}
		scope := TaskScope{TaskID: taskID, Source: "auto", Reason: "auto_extract:" + clipProvenanceValue(toolName, 80), CreatedByStep: step, TrafficID: trafficID}
		if kind == "ip" {
			scope.Kind = "ip"
			scope.Net = hostCIDR
		} else if host == root {
			scope.Kind = "root_domain"
			scope.Domain = root
		} else {
			scope.Kind = "subdomain"
			scope.Domain = host
		}
		if _, err := scoped.upsertTaskScopeResult(scope); err != nil {
			return err
		}

		if kind == "ip" {
			err = scoped.tx.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1`, host).Scan(&assetID)
		} else {
			assetType := "subdomain"
			if host == root {
				assetType = "root_domain"
			}
			err = scoped.tx.QueryRow(`SELECT id FROM assets WHERE type=$1 AND domain=$2 AND ($1 <> 'subdomain' OR COALESCE(record_type,'')='') ORDER BY id LIMIT 1`, assetType, host).Scan(&assetID)
		}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			created = true
			if kind == "ip" {
				companyID, resolveErr := scoped.resolveCompanyWithICP("", host, "")
				if resolveErr != nil {
					return resolveErr
				}
				var cseg any
				if v := calcCSegment(host); v != "" {
					cseg = v
				}
				err = scoped.tx.QueryRow(`
INSERT INTO assets(type, ip, c_segment, company_id, company_source, task_ids, source, verified, created_by_step, traffic_id)
VALUES ('ip', $1, $2::cidr, $3, 'scope', $4::bigint[], 'auto_extract', false, $5, $6)
RETURNING id`, host, cseg, companyID, fmt.Sprintf("{%d}", taskID), step, trafficID).Scan(&assetID)
			} else {
				assetType := "subdomain"
				if host == root {
					assetType = "root_domain"
				}
				companyID, resolveErr := scoped.resolveCompanyWithICP(root, "", "")
				if resolveErr != nil {
					return resolveErr
				}
				err = scoped.tx.QueryRow(`
INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids, source, verified, created_by_step, traffic_id)
VALUES ($1, $2, $3, $4, 'scope', $5::bigint[], 'auto_extract', false, $6, $7)
RETURNING id`, assetType, host, root, companyID, fmt.Sprintf("{%d}", taskID), step, trafficID).Scan(&assetID)
			}
		case err == nil:
			created = false
			_, err = scoped.tx.Exec(`
UPDATE assets SET
    task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END,
    last_seen=now(),
    created_by_step=CASE WHEN source='auto_extract' THEN $2 ELSE created_by_step END,
    traffic_id=CASE WHEN source='auto_extract' THEN $3 ELSE traffic_id END,
    verified=CASE WHEN source='auto_extract' THEN false ELSE verified END
WHERE id=$4`, taskID, step, trafficID, assetID)
		default:
			return err
		}
		if err != nil {
			return err
		}
		_, err = scoped.tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id, created_by_step, traffic_id)
VALUES ($1,$2,'auto_extract',$3,$4,$5,$6)
ON CONFLICT (task_id, asset_id) DO UPDATE SET
    source=CASE WHEN task_asset_links.source IN ('manual','agent','cyberspace') THEN task_asset_links.source ELSE 'auto_extract' END,
    source_summary=CASE WHEN task_asset_links.source IN ('manual','agent','cyberspace') THEN task_asset_links.source_summary ELSE EXCLUDED.source_summary END,
    source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id),
    created_by_step=CASE WHEN task_asset_links.source IN ('manual','agent','cyberspace') THEN task_asset_links.created_by_step ELSE EXCLUDED.created_by_step END,
    traffic_id=CASE WHEN task_asset_links.source IN ('manual','agent','cyberspace') THEN task_asset_links.traffic_id ELSE EXCLUDED.traffic_id END,
    updated_at=now()`, taskID, assetID, summary, sourceNode, step, trafficID)
		return err
	})
	return assetID, created, err
}

// RecordAssetCandidate stores a host that must not be written directly into the
// task's asset ledger yet. Evidence is merged across repeated observations.
func (s *AssetStore) RecordAssetCandidate(taskID int64, kind, host, root, relation string, evidence []string, toolName, step, trafficID string) error {
	step = clipProvenanceValue(step, 200)
	trafficID = clipProvenanceValue(trafficID, 200)
	if taskID <= 0 {
		return fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	if kind != "domain" && kind != "ip" {
		return fmt.Errorf("unsupported candidate kind %q", kind)
	}
	if relation != "in_scope" && relation != "cross_root" && relation != "external" {
		return fmt.Errorf("unsupported candidate relation %q", relation)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("candidate host is required")
	}
	status := "pending"
	if relation == "external" {
		status = "reference"
	}
	if len(evidence) == 0 {
		evidence = []string{"observed"}
	}
	if len(evidence) > 16 {
		evidence = evidence[:16]
	}
	for i := range evidence {
		evidence[i] = clipProvenanceValue(evidence[i], 160)
	}
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO asset_candidates(task_id, kind, host, root_domain, relation, status, evidence, source, created_by_step, traffic_id)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,'auto_extract',$8,$9)
ON CONFLICT (task_id, kind, host) DO UPDATE SET
    evidence=(
        SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb)
        FROM jsonb_array_elements_text(asset_candidates.evidence || EXCLUDED.evidence) AS value
    ),
    status=CASE WHEN EXCLUDED.relation='in_scope' AND asset_candidates.status IN ('pending','reference') THEN 'pending' ELSE asset_candidates.status END,
    relation=CASE WHEN EXCLUDED.relation='in_scope' AND asset_candidates.status IN ('pending','reference') THEN 'in_scope' ELSE asset_candidates.relation END,
    created_by_step=CASE WHEN asset_candidates.created_by_step='' THEN EXCLUDED.created_by_step ELSE asset_candidates.created_by_step END,
    traffic_id=CASE WHEN asset_candidates.traffic_id='' THEN EXCLUDED.traffic_id ELSE asset_candidates.traffic_id END,
    updated_at=now()
WHERE asset_candidates.status IN ('pending','reference')`, taskID, kind, host, root, relation, status, evidenceJSON, step, trafficID)
	return err
}

const candidateSelectCols = `id, task_id, kind, host, COALESCE(root_domain,''), relation, status,
    COALESCE(evidence::text,'[]'), source, COALESCE(created_by_step,''), COALESCE(traffic_id,''),
    first_seen::text, COALESCE(reviewed_at::text,''), updated_at::text`

func scanAssetCandidate(sc interface{ Scan(...any) error }) (AssetCandidate, error) {
	var c AssetCandidate
	var evidenceRaw string
	err := sc.Scan(&c.ID, &c.TaskID, &c.Kind, &c.Host, &c.RootDomain, &c.Relation, &c.Status,
		&evidenceRaw, &c.Source, &c.CreatedByStep, &c.TrafficID, &c.FirstSeen, &c.ReviewedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(evidenceRaw), &c.Evidence); err != nil {
		return c, err
	}
	return c, nil
}

func (s *AssetStore) ListAssetCandidates(taskID int64, status string, limit, offset int) ([]AssetCandidate, int, error) {
	if taskID <= 0 {
		return nil, 0, fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	where := `task_id=$1`
	args := []any{taskID}
	if status != "" && status != "all" {
		where += ` AND status=$2`
		args = append(args, status)
	}
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM asset_candidates WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	query := `SELECT ` + candidateSelectCols + ` FROM asset_candidates WHERE ` + where +
		fmt.Sprintf(` ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'reference' THEN 1 ELSE 2 END, updated_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args))
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AssetCandidate{}
	for rows.Next() {
		c, err := scanAssetCandidate(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

func (s *AssetStore) getAssetCandidate(taskID, candidateID int64) (AssetCandidate, error) {
	query := `SELECT ` + candidateSelectCols + ` FROM asset_candidates WHERE task_id=$1 AND id=$2`
	var row *sql.Row
	if s.tx != nil {
		row = s.tx.QueryRow(query, taskID, candidateID)
	} else {
		row = s.db.QueryRow(query, taskID, candidateID)
	}
	c, err := scanAssetCandidate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrAssetCandidateNotFound
	}
	return c, err
}

func (s *AssetStore) promoteCandidate(c AssetCandidate) (AssetCandidate, error) {
	var assetID int64
	var err error
	switch c.Kind {
	case "ip":
		assetID, err = s.UpsertIP(UpsertIPReq{IP: c.Host, TaskID: c.TaskID})
	case "domain":
		if c.Host == c.RootDomain {
			assetID, err = s.UpsertRootDomain(UpsertRootDomainReq{Domain: c.Host, TaskID: c.TaskID})
		} else {
			assetID, err = s.UpsertSubdomain(UpsertSubdomainReq{Domain: c.Host, TaskID: c.TaskID})
		}
	default:
		return c, fmt.Errorf("unsupported candidate kind %q", c.Kind)
	}
	if err != nil {
		return c, err
	}
	if err := s.SetTaskAssetSource(c.TaskID, assetID, "manual", "确认自动抽取候选: "+c.Host, nil); err != nil {
		return c, err
	}
	scope := TaskScope{TaskID: c.TaskID, Source: "manual", Reason: "确认自动抽取候选: " + c.Host}
	if c.Kind == "ip" {
		scope.Kind = "ip"
		scope.Net = ipToHostCIDR(c.Host)
	} else if c.Host == c.RootDomain {
		scope.Kind = "root_domain"
		scope.Domain = c.Host
	} else {
		scope.Kind = "subdomain"
		scope.Domain = c.Host
	}
	if _, err := s.upsertTaskScopeResult(scope); err != nil {
		return c, err
	}
	if _, err := s.tx.Exec(`UPDATE asset_candidates SET status='confirmed', relation='in_scope', reviewed_at=now(), updated_at=now() WHERE task_id=$1 AND id=$2`, c.TaskID, c.ID); err != nil {
		return c, err
	}
	return s.getAssetCandidate(c.TaskID, c.ID)
}

// ConfirmAssetCandidate promotes one reviewed candidate into the task's asset
// ledger and scope. Confirmed assets are manual/verified and survive rollback of
// their original auto-extraction step.
func (s *AssetStore) ConfirmAssetCandidate(taskID, candidateID int64) (AssetCandidate, error) {
	var out AssetCandidate
	err := s.withScopedTx(func(scoped *AssetStore) error {
		var c AssetCandidate
		var err error
		if scoped.tx != nil {
			c, err = scanAssetCandidate(scoped.tx.QueryRow(`SELECT `+candidateSelectCols+` FROM asset_candidates WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, candidateID))
		} else {
			c, err = scoped.getAssetCandidate(taskID, candidateID)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetCandidateNotFound
		}
		if err != nil {
			return err
		}
		switch c.Status {
		case "confirmed":
			out = c
			return nil
		case "pending":
		default:
			return fmt.Errorf("%w: status=%s relation=%s", ErrAssetCandidateState, c.Status, c.Relation)
		}
		if c.Relation == "external" {
			return fmt.Errorf("%w: external reference cannot be confirmed", ErrAssetCandidateState)
		}
		out, err = scoped.promoteCandidate(c)
		return err
	})
	return out, err
}

func (s *AssetStore) RejectAssetCandidate(taskID, candidateID int64) (AssetCandidate, error) {
	var out AssetCandidate
	err := s.withScopedTx(func(scoped *AssetStore) error {
		c, err := scanAssetCandidate(scoped.tx.QueryRow(`SELECT `+candidateSelectCols+` FROM asset_candidates WHERE task_id=$1 AND id=$2 FOR UPDATE`, taskID, candidateID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetCandidateNotFound
		}
		if err != nil {
			return err
		}
		switch c.Status {
		case "rejected":
			out = c
			return nil
		case "pending":
			if _, err := scoped.tx.Exec(`UPDATE asset_candidates SET status='rejected', reviewed_at=now(), updated_at=now() WHERE task_id=$1 AND id=$2`, taskID, candidateID); err != nil {
				return err
			}
			out, err = scoped.getAssetCandidate(taskID, candidateID)
			return err
		default:
			return fmt.Errorf("%w: status=%s", ErrAssetCandidateState, c.Status)
		}
	})
	return out, err
}

// ConfirmPendingCandidatesForScope is called when a scope is added explicitly.
// Matching pending candidates become ordinary verified assets without a separate
// per-candidate click.
func (s *AssetStore) ConfirmPendingCandidatesForScope(taskID int64, scope TaskScope) (int, error) {
	if scope.Source != "manual" && scope.Source != "agent" {
		return 0, nil
	}
	query := `SELECT id FROM asset_candidates WHERE task_id=$1 AND status IN ('pending','reference') AND `
	args := []any{taskID}
	switch scope.Kind {
	case "root_domain":
		query += `kind='domain' AND (host=$2 OR host LIKE '%.' || $2)`
		args = append(args, scope.Domain)
	case "subdomain":
		query += `kind='domain' AND host=$2`
		args = append(args, scope.Domain)
	case "ip", "cidr":
		query += `kind='ip' AND $2::cidr >>= host::inet`
		args = append(args, scope.Net)
	default:
		return 0, nil
	}
	confirmed := 0
	err := s.withScopedTx(func(scoped *AssetStore) error {
		rows, err := scoped.tx.Query(query, args...)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			if _, err := scoped.tx.Exec(`
UPDATE asset_candidates SET status='pending', relation='in_scope', updated_at=now()
WHERE task_id=$1 AND id=$2 AND status='reference' AND relation='external'`, taskID, id); err != nil {
				return err
			}
			if _, err := scoped.ConfirmAssetCandidate(taskID, id); err != nil {
				if errors.Is(err, ErrAssetCandidateNotFound) || errors.Is(err, ErrAssetCandidateState) {
					continue
				}
				return err
			}
			confirmed++
		}
		return nil
	})
	return confirmed, err
}

// RollbackTaskAssets detaches assets introduced by automatic extraction for one
// step and/or traffic id. Only unreferenced auto_extract assets are hard-deleted;
// manual asset links and confirmed candidates are preserved.
func (s *AssetStore) RollbackTaskAssets(taskID int64, source, step, trafficID string) (AssetRollbackResult, error) {
	var result AssetRollbackResult
	if taskID <= 0 {
		return result, fmt.Errorf("%w: task id must be positive", ErrTaskAssetInvalid)
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "auto_extract"
	}
	if source != "auto_extract" && source != "traffic" {
		return result, fmt.Errorf("%w: unsupported rollback source %q", ErrTaskAssetInvalid, source)
	}
	step = clipProvenanceValue(step, 200)
	trafficID = clipProvenanceValue(trafficID, 200)
	err := s.withScopedTx(func(scoped *AssetStore) error {
		rows, err := scoped.tx.Query(`
SELECT asset_id FROM task_asset_links
WHERE task_id=$1 AND source=$2
  AND ($3='' OR created_by_step=$3)
  AND ($4='' OR traffic_id=$4)
ORDER BY asset_id
FOR UPDATE`, taskID, source, step, trafficID)
		if err != nil {
			return err
		}
		var assetIDs []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			assetIDs = append(assetIDs, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range assetIDs {
			if _, err := scoped.tx.Exec(`DELETE FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, taskID, id); err != nil {
				return err
			}
			result.Detached++
			var assetSource string
			var remaining int
			err := scoped.tx.QueryRow(`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE id=$2 RETURNING source, cardinality(task_ids)`, taskID, id).Scan(&assetSource, &remaining)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if assetSource != "auto_extract" || remaining != 0 {
				continue
			}
			var refs int
			if err := scoped.tx.QueryRow(`
SELECT (SELECT count(*) FROM exploration_anchors WHERE asset_id=$1)
     + (SELECT count(*) FROM task_asset_links WHERE asset_id=$1)
     + (SELECT count(*) FROM task_cyberspace_evidence WHERE asset_id=$1)`, id).Scan(&refs); err != nil {
				return err
			}
			if refs != 0 {
				continue
			}
			res, err := scoped.tx.Exec(`DELETE FROM assets WHERE id=$1 AND source='auto_extract' AND cardinality(task_ids)=0`, id)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err == nil {
				result.Deleted += int(n)
			} else {
				return err
			}
		}
		res, err := scoped.tx.Exec(`
DELETE FROM task_scope WHERE task_id=$1 AND source='auto' AND reason LIKE 'auto_extract:%'
  AND ($2='' OR created_by_step=$2) AND ($3='' OR traffic_id=$3)`, taskID, step, trafficID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		result.ScopesDeleted = int(n)
		res, err = scoped.tx.Exec(`
DELETE FROM asset_candidates WHERE task_id=$1 AND source='auto_extract' AND status IN ('pending','reference')
  AND ($2='' OR created_by_step=$2) AND ($3='' OR traffic_id=$3)`, taskID, step, trafficID)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		result.CandidatesDeleted = int(n)
		return nil
	})
	return result, err
}
