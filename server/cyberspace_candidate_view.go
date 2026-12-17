package server

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/wpsec/ARTEX-local/db"
)

type cyberspaceServiceProfileInput struct {
	Index            int    `json:"index"`
	HTTPHost         string `json:"http_host"`
	TLSMode          string `json:"tls_mode"`
	TLSServerName    string `json:"tls_server_name"`
	AllowInsecureTLS bool   `json:"allow_insecure_tls"`
}

func (s *Server) listCyberspaceCandidateViews(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var offset int64
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || offset < 0 {
			writeErr(w, http.StatusBadRequest, "候选分页参数无效")
			return
		}
	}
	items, hasMore, err := s.cyberspace.db.TaskCyberspaceCandidateViews(r.Context(), task.ID, int(offset))
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "无法读取搜索候选")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "has_more": hasMore, "limit": db.MaxTaskCyberspaceCandidatePage})
}

// decideCyberspaceCandidate 将历史遗留的待处理候选直接加入任务并创建测试意图。
// 新发现流程会自动入队；这个接口不再要求复核理由、人工审批或服务白名单。
func (s *Server) decideCyberspaceCandidate(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(r.PathValue("candidate_id")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "候选标识无效")
		return
	}
	var body struct {
		Decision           string                          `json:"decision"`
		Reason             string                          `json:"reason"`
		ExecutionMode      string                          `json:"execution_mode"`
		ServiceHintIndexes []int                           `json:"service_hint_indexes"`
		ServiceProfiles    []cyberspaceServiceProfileInput `json:"service_profiles"`
	}
	if r.ContentLength != 0 && !decodeCyberspaceRequest(w, r, 8<<10, &body) {
		writeErr(w, http.StatusBadRequest, "请求内容无效")
		return
	}
	decision := strings.TrimSpace(body.Decision)
	if decision == "" {
		decision = "approve"
	}
	reason := strings.TrimSpace(body.Reason)
	if decision != "approve" && decision != "reject" {
		writeErr(w, http.StatusBadRequest, "decision 仅支持 approve 或 reject")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务标识无效")
		return
	}
	candidate, err := s.cyberspace.db.GetTaskCyberspaceCandidate(r.Context(), taskID, id.String())
	if err != nil {
		writeErr(w, http.StatusNotFound, "候选不存在")
		return
	}
	if decision == "reject" {
		if err := s.cyberspace.db.SetTaskCyberspaceCandidateDecision(r.Context(), taskID, candidate.ID, "rejected", "", reason); err != nil {
			writeErr(w, http.StatusConflict, "候选状态更新失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"candidate_id": candidate.ID, "handling_status": "rejected"})
		return
	}
	profiles := make(map[int]cyberspaceServiceProfileInput, len(body.ServiceProfiles))
	for _, profile := range body.ServiceProfiles {
		if profile.Index < 0 || profile.Index >= len(candidate.ServiceHints) {
			writeErr(w, http.StatusBadRequest, "服务画像索引无效")
			return
		}
		if _, exists := profiles[profile.Index]; exists {
			writeErr(w, http.StatusBadRequest, "服务画像重复")
			return
		}
		profiles[profile.Index] = profile
	}
	selectedServices := make([]db.TaskCyberspaceServiceHint, 0, len(body.ServiceHintIndexes))
	seenServices := make(map[int]struct{}, len(body.ServiceHintIndexes))
	for _, index := range body.ServiceHintIndexes {
		if index < 0 || index >= len(candidate.ServiceHints) {
			writeErr(w, http.StatusBadRequest, "服务线索索引无效")
			return
		}
		if _, exists := seenServices[index]; exists {
			writeErr(w, http.StatusBadRequest, "服务线索重复")
			return
		}
		service := candidate.ServiceHints[index]
		host := strings.TrimSpace(service.Host)
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else {
			host = db.DomainKey(host)
		}
		port, portErr := strconv.Atoi(strings.TrimSpace(service.Port))
		if host == "" || portErr != nil || port < 1 || port > 65535 {
			writeErr(w, http.StatusBadRequest, "服务线索缺少有效主机或端口")
			return
		}
		seenServices[index] = struct{}{}
		service.Host = host
		service.Port = strconv.Itoa(port)
		if strings.TrimSpace(service.ConnectAddress) != "" {
			ip := net.ParseIP(strings.TrimSpace(service.ConnectAddress))
			if ip == nil {
				writeErr(w, http.StatusBadRequest, "连接地址必须是有效 IP")
				return
			}
			service.ConnectAddress = ip.String()
		}
		if profile, ok := profiles[index]; ok {
			if err := applyCyberspaceServiceProfile(&service, profile); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		selectedServices = append(selectedServices, service)
	}
	if s.m == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务测试上下文不可用")
		return
	}
	liveTask, taskExists := s.m.Task(strconv.FormatInt(taskID, 10))
	if !taskExists || liveTask == nil || liveTask.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务测试上下文不可用")
		return
	}
	assets := s.cyberspace.db.Assets()
	registered := make([]db.RegisteredTaskDomain, 0, 1)
	reviewsByScope := make(map[string]cyberspaceCandidateReviewInput, 1)
	if ip := net.ParseIP(candidate.Domain); ip != nil {
		ports := make([]db.PortService, 0, len(selectedServices))
		for _, service := range selectedServices {
			port, _ := strconv.Atoi(service.Port)
			ports = append(ports, db.PortService{Port: port, Service: service.Protocol})
		}
		assetID, upsertErr := assets.UpsertIP(db.UpsertIPReq{IP: ip.String(), OpenPorts: ports, TaskID: taskID})
		if upsertErr != nil {
			writeErr(w, http.StatusInternalServerError, "IP 资产登记失败："+upsertErr.Error())
			return
		}
		sourceSummary := "网络空间搜索发现的 IP 服务候选"
		if containsCyberspaceEvidence(candidate.Sources, "task_egress") {
			sourceSummary = "任务出口发现的 IP 服务候选"
		}
		if err := assets.SetTaskAssetSource(taskID, assetID, "cyberspace", sourceSummary, nil); err != nil {
			writeErr(w, http.StatusInternalServerError, "记录 IP 资产来源失败")
			return
		}
		registered = append(registered, db.RegisteredTaskDomain{Domain: ip.String(), AssetID: assetID})
		reviewsByScope[ip.String()] = cyberspaceCandidateReviewInput{
			CandidateDomain: candidate.Domain, Priority: "medium", Assessment: "直接加入测试。",
			ExecutionMode: db.TaskCyberspaceExecutionFullAsset, Services: selectedServices,
		}
	} else {
		candidateDomain := db.DomainKey(candidate.Domain)
		if candidateDomain == "" {
			writeErr(w, http.StatusBadRequest, "候选域名无效")
			return
		}
		discovered := db.DiscoveredTaskDomain{
			Domain: candidateDomain, ICP: candidate.ICP, Sources: candidate.Sources,
			Relation: candidate.Relation, OwnershipEvidence: candidate.OwnershipEvidence,
		}
		registered, err = assets.RegisterDiscoveredTaskDomains(taskID, candidateDomain, []db.DiscoveredTaskDomain{discovered})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "候选域名登记失败："+err.Error())
			return
		}
		if len(registered) > 0 {
			reviewsByScope[registered[0].Domain] = cyberspaceCandidateReviewInput{
				CandidateDomain: candidate.Domain, Priority: "medium", Assessment: "直接加入测试。",
				ExecutionMode: db.TaskCyberspaceExecutionFullAsset, Services: selectedServices,
			}
		}
	}
	if len(registered) == 0 {
		writeErr(w, http.StatusConflict, "候选没有可登记的测试资产")
		return
	}
	decisionReason := reason
	if decisionReason == "" {
		decisionReason = "直接加入测试"
	}
	created := s.createCyberspaceCandidateIntents(r.Context(), liveTask, registered, reviewsByScope)
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateDecision(r.Context(), taskID, candidate.ID, "approved", db.TaskCyberspaceExecutionFullAsset, decisionReason); err != nil {
		writeErr(w, http.StatusConflict, "测试意图已创建，但候选状态更新失败；请刷新后重试")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidate_id": candidate.ID, "handling_status": "approved",
		"created_test_intents": created,
	})
}

func applyCyberspaceServiceProfile(service *db.TaskCyberspaceServiceHint, profile cyberspaceServiceProfileInput) error {
	if service == nil {
		return fmt.Errorf("服务连接画像无效")
	}
	httpHost := strings.TrimSpace(profile.HTTPHost)
	if httpHost != "" {
		if ip := net.ParseIP(httpHost); ip != nil {
			service.HTTPHost = ip.String()
		} else if service.HTTPHost = db.DomainKey(httpHost); service.HTTPHost == "" {
			return fmt.Errorf("HTTP Host 必须是有效域名或 IP")
		}
	}
	mode := strings.ToLower(strings.TrimSpace(profile.TLSMode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "none" && mode != "explicit" {
		return fmt.Errorf("TLS SNI 模式无效")
	}
	service.TLSMode = mode
	service.TLSServerName = ""
	if mode == "explicit" {
		serverName := db.DomainKey(profile.TLSServerName)
		if serverName == "" {
			return fmt.Errorf("指定 SNI 时必须填写有效域名")
		}
		service.TLSServerName = serverName
	}
	service.AllowInsecureTLS = profile.AllowInsecureTLS
	return nil
}

func (s *Server) reviewCyberspaceCandidateResult(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	id, err := uuid.Parse(strings.TrimSpace(r.PathValue("candidate_id")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "候选标识无效")
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if !decodeCyberspaceRequest(w, r, 8<<10, &body) {
		writeErr(w, http.StatusBadRequest, "结果标记内容无效")
		return
	}
	body.Decision = strings.TrimSpace(body.Decision)
	body.Reason = strings.TrimSpace(body.Reason)
	if (body.Decision != "confirmed" && body.Decision != "follow_up") || len([]rune(body.Reason)) > 2000 {
		writeErr(w, http.StatusBadRequest, "请选择确认结果或标记需要跟进，备注最长 2000 字")
		return
	}
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务标识无效")
		return
	}
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateResultReview(r.Context(), taskID, id.String(), body.Decision, body.Reason); err != nil {
		writeErr(w, http.StatusConflict, "候选不存在或状态保存失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidate_id": id.String(), "result_review_status": body.Decision, "result_review_reason": body.Reason,
	})
}

func (s *Server) reviewCyberspaceCandidateResults(w http.ResponseWriter, r *http.Request) {
	task := s.cyberspaceEvidenceTask(w, r)
	if task == nil {
		return
	}
	var body struct {
		Reviews []struct {
			CandidateID string `json:"candidate_id"`
			Decision    string `json:"decision"`
			Reason      string `json:"reason"`
		} `json:"reviews"`
	}
	if !decodeCyberspaceRequest(w, r, 64<<10, &body) || len(body.Reviews) == 0 || len(body.Reviews) > db.MaxTaskCyberspaceReviewBatch {
		writeErr(w, http.StatusBadRequest, "批量结果标记内容无效")
		return
	}
	reviews := make([]db.TaskCyberspaceCandidateResultReview, 0, len(body.Reviews))
	for _, item := range body.Reviews {
		id, err := uuid.Parse(strings.TrimSpace(item.CandidateID))
		item.Decision = strings.TrimSpace(item.Decision)
		item.Reason = strings.TrimSpace(item.Reason)
		if err != nil || (item.Decision != "confirmed" && item.Decision != "follow_up") || len([]rune(item.Reason)) > 2000 {
			writeErr(w, http.StatusBadRequest, "每项需选择确认结果或标记需要跟进，备注最长 2000 字")
			return
		}
		reviews = append(reviews, db.TaskCyberspaceCandidateResultReview{ID: id.String(), Status: item.Decision, Reason: item.Reason})
	}
	if err := s.cyberspace.db.SetTaskCyberspaceCandidateResultReviews(r.Context(), task.ID, reviews); err != nil {
		writeErr(w, http.StatusConflict, "存在无法保存的候选；本次批量标记未保存")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reviewed": len(reviews)})
}
