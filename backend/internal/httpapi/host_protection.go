package httpapi

import (
	"net/http"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

const hostProtectionSnapshotsPath = "/api/v1/operations/host-protection/node-snapshots"
const legacyHostProtectionSnapshotsPath = "/api/v1/operations/shirudo/node-snapshots"
const hostProtectionNodesPath = "/host-protection/nodes"
const legacyHostProtectionNodesPath = "/shirudo/nodes"

func (s *server) receiveHostProtectionSnapshot(w http.ResponseWriter, r *http.Request, digest string) {
	var input store.HostProtectionSnapshot
	if !readJSONLimit(w, r, &input, 64<<10) {
		return
	}
	out, err := s.store.ReceiveHostProtectionSnapshot(r.Context(), digest, input)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	respond(w, http.StatusOK, out)
}

func (s *server) hostProtectionNodes(w http.ResponseWriter, r *http.Request, user store.User, ws store.Workspace) {
	items, hasMore, err := s.store.ListHostProtectionNodes(r.Context(), ws.ID, user.ID)
	if err != nil {
		operationsFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, map[string]any{"items": items, "hasMore": hasMore})
}
