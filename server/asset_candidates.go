package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) listAssetCandidates(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	candidates, total, err := s.m.Assets().ListAssetCandidates(taskID, strings.TrimSpace(r.URL.Query().Get("status")), limit, offset)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates, "total": total})
}

func (s *Server) confirmAssetCandidate(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	candidateID, ok := pathInt(r, "candidateID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad candidate id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	candidate, err := s.m.Assets().ConfirmAssetCandidate(taskID, candidateID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	task.Notify()
	writeJSON(w, http.StatusOK, candidate)
}

func (s *Server) rejectAssetCandidate(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	candidateID, ok := pathInt(r, "candidateID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad candidate id")
		return
	}
	taskID, _ := parseTaskID(task.ID)
	candidate, err := s.m.Assets().RejectAssetCandidate(taskID, candidateID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	task.Notify()
	writeJSON(w, http.StatusOK, candidate)
}

func (s *Server) rollbackTaskAssets(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskAssetRequestBytes)
	var request struct {
		Source        string `json:"source"`
		CreatedByStep string `json:"created_by_step"`
		TrafficID     string `json:"traffic_id"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	taskID, _ := parseTaskID(task.ID)
	result, err := s.m.Assets().RollbackTaskAssets(taskID, request.Source, request.CreatedByStep, request.TrafficID)
	if err != nil {
		writeTaskAssetError(w, err)
		return
	}
	task.Notify()
	writeJSON(w, http.StatusOK, result)
}
