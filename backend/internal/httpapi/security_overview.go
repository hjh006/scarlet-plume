package httpapi

import (
	"net/http"
	"net/url"

	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

func (s *server) securityOverview(w http.ResponseWriter, r *http.Request, user store.User, ws store.Workspace) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	values, present := query["days"]
	if err != nil || (present && (len(values) != 1 || (values[0] != "7" && values[0] != "30"))) {
		fail(w, http.StatusBadRequest, "时间范围请选择 7 天或 30 天。")
		return
	}
	days := 7
	if query.Get("days") == "30" {
		days = 30
	}
	out, err := s.store.SecurityOverview(r.Context(), ws.ID, user.ID, days)
	if err != nil {
		storeFailure(w, err)
		return
	}
	respond(w, http.StatusOK, out)
}
