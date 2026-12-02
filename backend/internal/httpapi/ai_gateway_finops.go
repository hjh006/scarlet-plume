package httpapi

import (
	"errors"
	"net/http"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

func (s *server) getGatewayFinOps(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	if ws.Role != "owner" {
		fail(w, http.StatusForbidden, "需要工作空间负责人权限。")
		return
	}
	query := r.URL.Query()
	page, err := s.store.GatewayFinOps(r.Context(), ws.ID, u.ID, query.Get("requestId"), query.Get("before"))
	if err != nil {
		gatewayFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, page)
}

func (s *server) recordGatewayInvoice(w http.ResponseWriter, r *http.Request, u store.User, ws store.Workspace) {
	if ws.Role != "owner" {
		fail(w, http.StatusForbidden, "需要工作空间负责人权限。")
		return
	}
	var input store.GatewayInvoiceInput
	if !readJSONLimit(w, r, &input, 4096) {
		return
	}
	err := s.store.RecordGatewayInvoice(r.Context(), ws.ID, u.ID, r.PathValue("reservationId"), input)
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "调用状态、供应商响应编号或账单行存在冲突，请核对原始账单和已登记记录。")
		return
	}
	if err != nil {
		gatewayFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, map[string]bool{"recorded": true})
}
