package httpapi

import (
	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
	"net/http"
	"strconv"
	"time"
)

func (s *server) aiSecurityRoutes(mux *http.ServeMux) {
	const base = "/api/v1/workspaces/{slug}/ai-security"
	mux.HandleFunc("GET "+base, s.workspace(false, s.getAISecurity))
	mux.HandleFunc("GET "+base+"/inventory", s.workspace(false, s.getAISecurityInventory))
	mux.HandleFunc("GET "+base+"/inventory/agents", s.workspace(false, s.getAIAgentInventory))
	mux.HandleFunc("POST "+base+"/inventory/agents/import", s.workspace(true, s.importAIAgentInventory))
	s.aiAgentKubernetesRoutes(mux, base+"/inventory/agents")
	mux.HandleFunc("GET "+base+"/artifacts", s.workspace(false, s.getAISecurityArtifacts))
	mux.HandleFunc("PUT "+base+"/configuration", s.workspace(true, s.putAISecurity))
	mux.HandleFunc("POST "+base+"/evaluate", s.workspace(true, s.evaluateAISecurity))
	mux.HandleFunc("POST "+base+"/evaluations", s.workspace(true, s.runAISecurityEvaluations))
	mux.HandleFunc("POST "+base+"/publish", s.workspace(false, s.publishAISecurity))
	mux.HandleFunc("POST "+base+"/approvals", s.workspace(true, s.requestAISecurityApproval))
	mux.HandleFunc("POST "+base+"/approvals/{approval}/review", s.workspace(false, s.reviewAISecurityApproval))
	mux.HandleFunc("GET "+base+"/export", s.workspace(false, s.exportAISecurity))
	mux.HandleFunc("GET "+base+"/runtime-config", s.workspace(false, s.runtimeAISecurityConfig))
	s.aiSecurityRegressionRoutes(mux)
	s.aiSecurityHistoryRoutes(mux)
}
func (s *server) getAISecurityInventory(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	v, err := s.store.AISecurityInventory(r.Context(), ws.ID, u.ID)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	respond(w, http.StatusOK, v)
}
func (s *server) getAIAgentInventory(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	q := r.URL.Query()
	result, err := s.store.AIAgentInventory(r.Context(), ws.ID, u.ID, q.Get("applicationId"), q.Get("principalId"))
	if err != nil {
		operationsFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, result)
}

func (s *server) importAIAgentInventory(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var input store.AIAgentInventoryManifest
	if !readJSONLimit(w, r, &input, 64<<10) {
		return
	}
	if err := s.store.ImportAIAgentInventory(r.Context(), ws.ID, u.ID, input); err != nil {
		operationsFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) getAISecurityArtifacts(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	items, err := s.store.AISecurityArtifacts(r.Context(), ws.ID, u.ID)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, items)
}
func (s *server) getAISecurity(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	v, e := s.store.AISecurityBundle(r.Context(), ws.ID, u.ID)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 200, v)
}
func (s *server) putAISecurity(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var in struct {
		ExpectedRevision int64             `json:"expectedRevision"`
		Configuration    aisecurity.Config `json:"configuration"`
	}
	if !readJSONLimit(w, r, &in, 1<<20) {
		return
	}
	v, e := s.store.SaveAISecurityConfiguration(r.Context(), ws.ID, u.ID, in.ExpectedRevision, in.Configuration)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 200, v)
}
func (s *server) evaluateAISecurity(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var in aisecurity.Request
	if !readJSONLimit(w, r, &in, 2<<20) {
		return
	}
	v, e := s.store.EvaluateAISecurity(r.Context(), ws.ID, u.ID, in)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 201, v)
}
func (s *server) runAISecurityEvaluations(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var in struct {
		PackID int64 `json:"packId"`
	}
	if !readJSONLimit(w, r, &in, 1024) {
		return
	}
	v, e := s.store.RunAISecurityRegression(r.Context(), ws.ID, u.ID, in.PackID)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 201, v)
}
func (s *server) publishAISecurity(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var in struct {
		ExpectedRevision int64  `json:"expectedRevision"`
		EvaluationID     int64  `json:"evaluationId"`
		Note             string `json:"note"`
	}
	if !readJSONLimit(w, r, &in, 4096) {
		return
	}
	v, e := s.store.PublishAISecurity(r.Context(), ws.ID, u.ID, in.ExpectedRevision, in.EvaluationID, in.Note)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 200, v)
}
func (s *server) requestAISecurityApproval(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	var in struct {
		ExpectedRevision int64              `json:"expectedRevision"`
		Request          aisecurity.Request `json:"request"`
	}
	if !readJSONLimit(w, r, &in, 64<<10) {
		return
	}
	v, e := s.store.RequestAISecurityApproval(r.Context(), ws.ID, u.ID, in.ExpectedRevision, in.Request)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 201, v)
}
func (s *server) reviewAISecurityApproval(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	id, e := strconv.ParseInt(r.PathValue("approval"), 10, 64)
	if e != nil || id < 1 {
		fail(w, 404, "找不到审批记录。")
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if !readJSONLimit(w, r, &in, 4096) {
		return
	}
	v, e := s.store.ReviewAISecurityApproval(r.Context(), ws.ID, u.ID, id, in.Decision, in.Note)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	respond(w, 200, v)
}
func (s *server) exportAISecurity(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	v, e := s.store.AISecurityBundle(r.Context(), ws.ID, u.ID)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="ai-security-evaluation-evidence.json"`)
	respond(w, 200, map[string]any{"kind": "ai-security-control-plane-evidence", "mode": "evaluation", "workspace": ws.Slug, "bundle": v, "scope": map[string]any{"mode": "bounded_preview", "readAt": time.Now().UTC(), "historyCoverage": v.HistoryCoverage, "configurationIncluded": true, "regressionPackContentsIncluded": false, "limitations": []string{"仅包含最近100条决策、30批评估、100条审批预览；不表示全量历史。", "需按各集合分页导出；历史记录不代表当前发布资格或实际执行。"}}})
}
func (s *server) runtimeAISecurityConfig(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	v, revision, e := s.store.AISecurityRuntimeConfig(r.Context(), ws.ID, u.ID)
	if e != nil {
		operationsFailure(w, e)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="ai-security-published-config.json"`)
	w.Header().Set("X-Configuration-Revision", strconv.FormatInt(revision, 10))
	respond(w, 200, v)
}
