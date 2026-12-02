package httpapi

import (
	"net/http"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
	"github.com/hjh006/scarlet-plume/backend/pkg/aiendpointdiscovery"
)

const endpointAIDiscoveryPath = "/api/v1/endpoint/ai-discovery"

func (s *server) endpointAIDiscoveryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+endpointAIDiscoveryPath, s.operationsExternal("security_events", s.receiveEndpointAIDiscovery))
	mux.HandleFunc("GET /api/v1/workspaces/{slug}/ai-security/endpoint-inventory", s.workspace(false, s.endpointAIInventory))
	mux.HandleFunc("PUT /api/v1/workspaces/{slug}/ai-security/endpoint-inventory/review", s.workspace(true, s.reviewEndpointAIInventory))
}

func (s *server) receiveEndpointAIDiscovery(w http.ResponseWriter, r *http.Request, tokenDigest string) {
	var report aiendpointdiscovery.Report
	if !readJSONLimit(w, r, &report, 64<<10) {
		return
	}
	out, err := s.store.ReceiveEndpointAIDiscovery(r.Context(), tokenDigest, report)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	respond(w, http.StatusOK, out)
}

func (s *server) reviewEndpointAIInventory(w http.ResponseWriter, r *http.Request, user store.User, ws store.Workspace) {
	var in store.EndpointAIReviewInput
	if !readJSONLimit(w, r, &in, 8<<10) {
		return
	}
	if err := s.store.ReviewEndpointAI(r.Context(), ws.ID, user.ID, in); err != nil {
		operationsFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) endpointAIInventory(w http.ResponseWriter, r *http.Request, user store.User, ws store.Workspace) {
	out, err := s.store.EndpointAIInventory(r.Context(), ws.ID, user.ID)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, out)
}
