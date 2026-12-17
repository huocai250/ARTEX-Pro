package db

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"
)

const candidateEvidenceSQL = `jsonb_build_object(
  'icp', c.icp, 'sources', c.sources, 'relation', c.relation,
  'ownership_evidence', c.ownership_evidence, 'service_hints', c.service_hints,
  'related_addresses', c.related_addresses, 'dns_evidence', c.dns_evidence)`

// Carry pre-upgrade reviews forward before another discovery can replace their evidence.
const candidateStoredReviewSQL = `COALESCE(c.last_review, CASE WHEN c.assessment <> '' THEN
  jsonb_build_object('priority', c.priority, 'assessment', c.assessment, 'evidence', ` + candidateEvidenceSQL + `)
END)`

type TaskCyberspaceCandidateEvidence struct {
	ICP               string                      `json:"icp,omitempty"`
	Sources           []string                    `json:"sources"`
	Relation          string                      `json:"relation,omitempty"`
	OwnershipEvidence []string                    `json:"ownership_evidence"`
	ServiceHints      []TaskCyberspaceServiceHint `json:"service_hints,omitempty"`
	RelatedAddresses  []string                    `json:"related_addresses,omitempty"`
	DNSEvidence       []TaskCyberspaceDNSEvidence `json:"dns_evidence,omitempty"`
}

type TaskCyberspaceCandidateReviewSnapshot struct {
	Priority   string                          `json:"priority"`
	Assessment string                          `json:"assessment"`
	RecordedAt *time.Time                      `json:"recorded_at,omitempty"`
	Evidence   TaskCyberspaceCandidateEvidence `json:"evidence"`
}

type TaskCyberspaceCandidateResultReviewSnapshot struct {
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	ReviewedAt time.Time `json:"reviewed_at"`
}

type TaskCyberspaceCandidateView struct {
	ID                  string                                        `json:"candidate_id"`
	Domain              string                                        `json:"domain"`
	CollectedAt         *time.Time                                    `json:"collected_at,omitempty"`
	Evidence            TaskCyberspaceCandidateEvidence               `json:"evidence"`
	LastReview          *TaskCyberspaceCandidateReviewSnapshot        `json:"last_review,omitempty"`
	ChangedFields       []string                                      `json:"changed_fields,omitempty"`
	HandlingStatus      string                                        `json:"handling_status"`
	HandlingReason      string                                        `json:"handling_reason,omitempty"`
	ExecutionMode       string                                        `json:"execution_mode,omitempty"`
	TestState           string                                        `json:"test_state"`
	TestReason          string                                        `json:"test_reason,omitempty"`
	FindingCount        int                                           `json:"finding_count"`
	FindingSummaries    []string                                      `json:"finding_summaries,omitempty"`
	ResultReviewStatus  string                                        `json:"result_review_status,omitempty"`
	ResultReviewReason  string                                        `json:"result_review_reason,omitempty"`
	ResultReviewedAt    *time.Time                                    `json:"result_reviewed_at,omitempty"`
	ResultReviewHistory []TaskCyberspaceCandidateResultReviewSnapshot `json:"result_review_history,omitempty"`
}

func (d *DB) TaskCyberspaceCandidateViews(ctx context.Context, taskID int64, offset int) ([]TaskCyberspaceCandidateView, bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT c.id::text, c.domain, c.collected_at, `+candidateEvidenceSQL+`, `+candidateStoredReviewSQL+`,
c.handling_status,c.handling_reason,c.execution_mode,
	COALESCE((SELECT CASE
  WHEN bool_or(n.state='running') THEN 'running'
	  WHEN bool_or(n.state='paused') THEN 'paused'
	  WHEN bool_or(n.state='open') THEN 'queued'
	  WHEN bool_or(n.state IN ('blocked','stopped','exhausted')) THEN 'needs_review'
	  WHEN bool_or(n.state='done') THEN 'completed'
  ELSE 'not_scheduled' END
 FROM exploration_anchors ea
	 JOIN assets a ON a.id=ea.asset_id
 JOIN exploration_nodes n ON n.id=ea.node_id AND n.exploration_id=t.exploration_id
	 WHERE n.kind='intent' AND n.payload->>'source'='cyberspace_search'
	   AND (a.domain=c.domain OR a.ip=c.domain OR n.payload->>'candidate_domain'=c.domain)), 'not_scheduled'),
	COALESCE((SELECT n.blocked_reason
	 FROM exploration_anchors ea
	 JOIN assets a ON a.id=ea.asset_id
	 JOIN exploration_nodes n ON n.id=ea.node_id AND n.exploration_id=t.exploration_id
	 WHERE n.kind='intent' AND n.payload->>'source'='cyberspace_search'
	   AND n.state='paused' AND n.blocked_reason <> ''
	   AND (a.domain=c.domain OR a.ip=c.domain OR n.payload->>'candidate_domain'=c.domain)
	 ORDER BY n.id DESC LIMIT 1), ''),
	COALESCE((SELECT count(DISTINCT n.id)
 FROM exploration_anchors ea
	 JOIN assets a ON a.id=ea.asset_id
 JOIN exploration_nodes n ON n.id=ea.node_id AND n.exploration_id=t.exploration_id
	 WHERE n.kind='finding' AND (a.domain=c.domain OR a.ip=c.domain OR EXISTS(
	   SELECT 1 FROM exploration_anchors intent_anchor
	   JOIN exploration_nodes intent ON intent.id=intent_anchor.node_id AND intent.exploration_id=t.exploration_id
	   WHERE intent.kind='intent' AND intent.payload->>'source'='cyberspace_search'
	     AND intent.payload->>'candidate_domain'=c.domain AND intent_anchor.asset_id=ea.asset_id))),0),
COALESCE((SELECT array_to_json(array_agg(DISTINCT COALESCE(n.payload->>'summary','未命名发现') ORDER BY COALESCE(n.payload->>'summary','未命名发现')))::text
 FROM exploration_anchors ea
	 JOIN assets a ON a.id=ea.asset_id
 JOIN exploration_nodes n ON n.id=ea.node_id AND n.exploration_id=t.exploration_id
	 WHERE n.kind='finding' AND (a.domain=c.domain OR a.ip=c.domain OR EXISTS(
	   SELECT 1 FROM exploration_anchors intent_anchor
	   JOIN exploration_nodes intent ON intent.id=intent_anchor.node_id AND intent.exploration_id=t.exploration_id
	   WHERE intent.kind='intent' AND intent.payload->>'source'='cyberspace_search'
	     AND intent.payload->>'candidate_domain'=c.domain AND intent_anchor.asset_id=ea.asset_id))), '[]'),
c.result_review_status,c.result_review_reason,c.result_reviewed_at,COALESCE(c.result_review_history,'[]'::jsonb)
FROM task_cyberspace_candidates c
JOIN tasks t ON t.id=c.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL
WHERE c.task_id=$1 ORDER BY c.domain LIMIT $2 OFFSET $3`, taskID, MaxTaskCyberspaceCandidatePage+1, offset)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	items := make([]TaskCyberspaceCandidateView, 0, MaxTaskCyberspaceCandidatePage)
	for rows.Next() {
		var item TaskCyberspaceCandidateView
		var evidence, review, resultReviewHistory []byte
		var findingSummaries string
		if err := rows.Scan(&item.ID, &item.Domain, &item.CollectedAt, &evidence, &review, &item.HandlingStatus, &item.HandlingReason, &item.ExecutionMode, &item.TestState, &item.TestReason, &item.FindingCount, &findingSummaries, &item.ResultReviewStatus, &item.ResultReviewReason, &item.ResultReviewedAt, &resultReviewHistory); err != nil {
			return nil, false, err
		}
		if err := json.Unmarshal(evidence, &item.Evidence); err != nil {
			return nil, false, fmt.Errorf("decode candidate evidence: %w", err)
		}
		if findingSummaries != "" {
			if err := json.Unmarshal([]byte(findingSummaries), &item.FindingSummaries); err != nil {
				return nil, false, fmt.Errorf("decode candidate finding summaries: %w", err)
			}
		}
		if len(review) > 0 {
			if err := json.Unmarshal(review, &item.LastReview); err != nil {
				return nil, false, fmt.Errorf("decode candidate review snapshot: %w", err)
			}
			if item.LastReview != nil {
				item.ChangedFields = candidateEvidenceChanges(item.LastReview.Evidence, item.Evidence)
			}
		}
		if err := json.Unmarshal(resultReviewHistory, &item.ResultReviewHistory); err != nil {
			return nil, false, fmt.Errorf("decode candidate result review history: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(items) > MaxTaskCyberspaceCandidatePage {
		return items[:MaxTaskCyberspaceCandidatePage], true, nil
	}
	return items, false, nil
}

func candidateEvidenceChanges(previous, current TaskCyberspaceCandidateEvidence) []string {
	var fields []string
	if !sameCandidateEvidenceSet(previous.Sources, current.Sources) {
		fields = append(fields, "sources")
	}
	if previous.ICP != current.ICP || previous.Relation != current.Relation ||
		!sameCandidateEvidenceSet(previous.OwnershipEvidence, current.OwnershipEvidence) {
		fields = append(fields, "ownership")
	}
	if !sameCandidateEvidenceSet(previous.ServiceHints, current.ServiceHints) || !sameCandidateEvidenceSet(previous.RelatedAddresses, current.RelatedAddresses) {
		fields = append(fields, "service_hints")
	}
	return fields
}

func sameCandidateEvidenceSet[T comparable](left, right []T) bool {
	asSet := func(items []T) map[T]struct{} {
		set := make(map[T]struct{}, len(items))
		for _, item := range items {
			set[item] = struct{}{}
		}
		return set
	}
	return maps.Equal(asSet(left), asSet(right))
}
