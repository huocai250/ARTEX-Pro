package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func cleanupAutoExtractTask(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	t.Cleanup(func() {
		rows, err := d.Query(`SELECT id FROM assets WHERE $1 = ANY(task_ids)`, taskID)
		if err == nil {
			var ids []int64
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
			if len(ids) > 0 {
				_, _ = d.Assets().DeleteByIDs(ids)
			}
		}
		_ = d.DeleteTask(taskID)
	})
}

func TestAutoExtractedAssetAndCandidateRollbackByStep(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("auto extract rollback", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupAutoExtractTask(t, d, task.ID)
	suffix := time.Now().UnixNano()
	root := fmt.Sprintf("auto-rollback-%d.com", suffix)
	host := "api." + root
	if _, err := assets.AddAgentScope(task.ID, "root_domain", root, "test target", "manual"); err != nil {
		t.Fatal(err)
	}

	assetID, created, err := assets.RecordAutoExtractedAsset(task.ID, "domain", host, "httpx", "step-1", "traffic-1", "auto extraction test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !created || assetID <= 0 {
		t.Fatalf("asset not created: id=%d created=%v", assetID, created)
	}
	var source string
	var verified bool
	if err := d.QueryRow(`SELECT source, verified FROM assets WHERE id=$1`, assetID).Scan(&source, &verified); err != nil {
		t.Fatal(err)
	}
	if source != "auto_extract" || verified {
		t.Fatalf("new auto asset source=%q verified=%v, want auto_extract/false", source, verified)
	}
	var linkSource string
	if err := d.QueryRow(`SELECT source FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, assetID).Scan(&linkSource); err != nil {
		t.Fatal(err)
	}
	if linkSource != "auto_extract" {
		t.Fatalf("link source=%q, want auto_extract", linkSource)
	}

	crossA := fmt.Sprintf("partner-one-%d.net", suffix)
	crossB := fmt.Sprintf("partner-two-%d.net", suffix)
	if err := assets.RecordAssetCandidate(task.ID, "domain", crossA, crossA, "cross_root", []string{"http_request_line"}, "httpx", "step-1", "traffic-1"); err != nil {
		t.Fatal(err)
	}
	if err := assets.RecordAssetCandidate(task.ID, "domain", crossB, crossB, "cross_root", []string{"http_request_line"}, "httpx", "step-2", "traffic-2"); err != nil {
		t.Fatal(err)
	}
	var assetsCount, scopesCount, pendingCandidates int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, host).Scan(&assetsCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain=$2 AND source='auto'`, task.ID, host).Scan(&scopesCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_candidates WHERE task_id=$1 AND status='pending'`, task.ID).Scan(&pendingCandidates); err != nil {
		t.Fatal(err)
	}
	if assetsCount != 1 || scopesCount != 1 || pendingCandidates != 2 {
		t.Fatalf("before rollback assets=%d autoScopes=%d pending=%d", assetsCount, scopesCount, pendingCandidates)
	}

	result, err := assets.RollbackTaskAssets(task.ID, "auto_extract", "step-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Detached != 1 || result.Deleted != 1 || result.ScopesDeleted != 1 || result.CandidatesDeleted != 1 {
		t.Fatalf("unexpected rollback result: %+v", result)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assetsCount); err != nil {
		t.Fatal(err)
	}
	if assetsCount != 0 {
		t.Fatalf("auto asset survived rollback: count=%d", assetsCount)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_candidates WHERE task_id=$1 AND host=$2`, task.ID, crossA).Scan(&pendingCandidates); err != nil {
		t.Fatal(err)
	}
	if pendingCandidates != 0 {
		t.Fatalf("step-1 candidate survived rollback: count=%d", pendingCandidates)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asset_candidates WHERE task_id=$1 AND host=$2 AND status='pending'`, task.ID, crossB).Scan(&pendingCandidates); err != nil {
		t.Fatal(err)
	}
	if pendingCandidates != 1 {
		t.Fatalf("step-2 candidate was removed: count=%d", pendingCandidates)
	}
	var manualScope int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='root_domain' AND domain=$2 AND source='manual'`, task.ID, root).Scan(&manualScope); err != nil {
		t.Fatal(err)
	}
	if manualScope != 1 {
		t.Fatalf("manual root scope removed by auto rollback: count=%d", manualScope)
	}
}

func TestConfirmedCandidateSurvivesAutoRollback(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("candidate confirmation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupAutoExtractTask(t, d, task.ID)
	suffix := time.Now().UnixNano()
	root := fmt.Sprintf("confirm-candidate-%d.com", suffix)
	host := "portal." + root
	if _, err := assets.AddAgentScope(task.ID, "root_domain", root, "test target", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := assets.RecordAssetCandidate(task.ID, "domain", host, root, "in_scope", []string{"header:host"}, "curl", "step-1", "traffic-1"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, host).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("pending candidate was inserted into assets: count=%d", count)
	}
	candidate, err := confirmCandidateByHost(t, d, assets, task.ID, host)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Status != "confirmed" || candidate.Relation != "in_scope" {
		t.Fatalf("unexpected confirmed candidate: %+v", candidate)
	}
	var assetID int64
	var source string
	var verified bool
	if err := d.QueryRow(`SELECT id, source, verified FROM assets WHERE type='subdomain' AND domain=$1`, host).Scan(&assetID, &source, &verified); err != nil {
		t.Fatal(err)
	}
	if source != "manual" || !verified {
		t.Fatalf("confirmed asset source=%q verified=%v", source, verified)
	}
	var linkSource, scopeSource string
	if err := d.QueryRow(`SELECT source FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, assetID).Scan(&linkSource); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT source FROM task_scope WHERE task_id=$1 AND kind='subdomain' AND domain=$2`, task.ID, host).Scan(&scopeSource); err != nil {
		t.Fatal(err)
	}
	if linkSource != "manual" || scopeSource != "manual" {
		t.Fatalf("confirmed provenance link=%q scope=%q, want manual/manual", linkSource, scopeSource)
	}

	result, err := assets.RollbackTaskAssets(task.ID, "auto_extract", "step-1", "traffic-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.Detached != 0 || result.Deleted != 0 || result.CandidatesDeleted != 0 {
		t.Fatalf("auto rollback touched confirmed asset: %+v", result)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM asset_candidates WHERE id=$1`, candidate.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if count != 1 || status != "confirmed" {
		t.Fatalf("confirmed data changed after rollback: assets=%d status=%q", count, status)
	}
}

func confirmCandidateByHost(t *testing.T, d *DB, assets *AssetStore, taskID int64, host string) (AssetCandidate, error) {
	t.Helper()
	var id int64
	if err := d.QueryRow(`SELECT id FROM asset_candidates WHERE task_id=$1 AND host=$2`, taskID, host).Scan(&id); err != nil {
		return AssetCandidate{}, err
	}
	return assets.ConfirmAssetCandidate(taskID, id)
}

func TestExternalReferenceBecomesScopedOnlyAfterExplicitScope(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("external reference scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupAutoExtractTask(t, d, task.ID)
	suffix := time.Now().UnixNano()
	root := fmt.Sprintf("reference-target-%d.com", suffix)
	if _, err := assets.AddAgentScope(task.ID, "root_domain", root, "test target", "manual"); err != nil {
		t.Fatal(err)
	}
	externalRoot := fmt.Sprintf("external-%d.net", suffix)
	host := "www." + externalRoot
	if err := assets.RecordAssetCandidate(task.ID, "domain", host, externalRoot, "external", []string{"html:a[href]"}, "curl", "step-ref", "traffic-ref"); err != nil {
		t.Fatal(err)
	}
	var status, relation string
	if err := d.QueryRow(`SELECT status, relation FROM asset_candidates WHERE task_id=$1 AND host=$2`, task.ID, host).Scan(&status, &relation); err != nil {
		t.Fatal(err)
	}
	if status != "reference" || relation != "external" {
		t.Fatalf("external candidate status=%q relation=%q", status, relation)
	}
	candidate, err := confirmCandidateByHost(t, d, assets, task.ID, host)
	if !errors.Is(err, ErrAssetCandidateState) {
		t.Fatalf("external reference confirm error=%v candidate=%+v", err, candidate)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, host).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("external reference entered assets: count=%d", count)
	}

	if _, err := assets.AddAgentScope(task.ID, "root_domain", externalRoot, "explicitly include", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT status, relation FROM asset_candidates WHERE task_id=$1 AND host=$2`, task.ID, host).Scan(&status, &relation); err != nil {
		t.Fatal(err)
	}
	if status != "confirmed" || relation != "in_scope" {
		t.Fatalf("explicit scope did not confirm reference: status=%q relation=%q", status, relation)
	}
	var source string
	var verified bool
	if err := d.QueryRow(`SELECT source, verified FROM assets WHERE domain=$1`, host).Scan(&source, &verified); err != nil {
		t.Fatal(err)
	}
	if source != "manual" || !verified {
		t.Fatalf("explicitly scoped reference source=%q verified=%v", source, verified)
	}
}

func TestManualScopeRegistrationConfirmsPendingCandidate(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("manual registration confirms", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanupAutoExtractTask(t, d, task.ID)
	suffix := time.Now().UnixNano()
	root := fmt.Sprintf("manual-confirm-%d.com", suffix)
	host := "edge." + root
	if err := assets.RecordAssetCandidate(task.ID, "domain", host, root, "in_scope", []string{"header:host"}, "curl", "step-manual", "traffic-manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.RegisterTaskAssetScopes(task.ID, []ScopeInput{{Kind: "domain", Value: root}}); err != nil {
		t.Fatal(err)
	}
	var status, relation string
	if err := d.QueryRow(`SELECT status, relation FROM asset_candidates WHERE task_id=$1 AND host=$2`, task.ID, host).Scan(&status, &relation); err != nil {
		t.Fatal(err)
	}
	if status != "confirmed" || relation != "in_scope" {
		t.Fatalf("manual registration left candidate status=%q relation=%q", status, relation)
	}
	var source string
	var verified bool
	if err := d.QueryRow(`SELECT source, verified FROM assets WHERE type='subdomain' AND domain=$1`, host).Scan(&source, &verified); err != nil {
		t.Fatal(err)
	}
	if source != "manual" || !verified {
		t.Fatalf("candidate confirmed by manual registration source=%q verified=%v", source, verified)
	}
}
