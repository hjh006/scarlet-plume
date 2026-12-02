package httpapi

import (
	"errors"
	"net/http"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

func aiActivityApplicationFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, "请选择 AI 使用活动和当前已发布的应用，并核对提交版本。")
	case errors.Is(err, store.ErrConflict):
		fail(w, http.StatusConflict, "活动、应用关联或已发布目录已变化。请刷新后重新核对。")
	case errors.Is(err, store.ErrForbidden):
		fail(w, http.StatusForbidden, "仅工作区负责人可更改 AI 应用关联。")
	default:
		storeFailure(w, err)
	}
}

func (s *server) getAIActivityApplication(w http.ResponseWriter, r *http.Request, user store.User, workspace store.Workspace) {
	activityID, ok := activityPathID(w, r)
	if !ok {
		return
	}
	out, err := s.store.AIActivityApplication(r.Context(), workspace.ID, user.ID, activityID)
	if err != nil {
		aiActivityApplicationFailure(w, err)
		return
	}
	respond(w, http.StatusOK, out)
}

func (s *server) putAIActivityApplication(w http.ResponseWriter, r *http.Request, user store.User, workspace store.Workspace) {
	if workspace.Role != "owner" {
		aiActivityApplicationFailure(w, store.ErrForbidden)
		return
	}
	activityID, ok := activityPathID(w, r)
	if !ok {
		return
	}
	var body struct {
		ApplicationID            *string `json:"applicationId"`
		CatalogDigest            *string `json:"catalogDigest"`
		ExpectedActivityRevision int64   `json:"expectedActivityRevision"`
		ExpectedRevision         *int64  `json:"expectedRevision"`
	}
	if !readJSONLimit(w, r, &body, 2048) {
		return
	}
	if body.ApplicationID == nil || body.CatalogDigest == nil || body.ExpectedRevision == nil {
		aiActivityApplicationFailure(w, store.ErrInvalid)
		return
	}
	in := store.AIActivityApplicationInput{
		ApplicationID: *body.ApplicationID, CatalogDigest: *body.CatalogDigest,
		ExpectedActivityRevision: body.ExpectedActivityRevision, ExpectedRevision: *body.ExpectedRevision,
	}
	out, err := s.store.SaveAIActivityApplication(r.Context(), workspace.ID, user.ID, activityID, in)
	if err != nil {
		aiActivityApplicationFailure(w, err)
		return
	}
	respond(w, http.StatusOK, out)
}
