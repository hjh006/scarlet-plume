package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestPrivateConfigurationRejectsUnknownFieldsPermissionsAndTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bindings.json")
	for _, tc := range []struct {
		name, raw string
		mode      os.FileMode
		ok        bool
	}{{"private valid", `{"credentials":[],"targets":{}}`, 0600, true}, {"unknown upstream override", `{"credentials":[],"targets":{},"upstream":"http://elsewhere"}`, 0600, false}, {"trailing payload", `{"credentials":[],"targets":{}} {}`, 0600, false}, {"world readable", `{"credentials":[],"targets":{}}`, 0644, false}, {"oversized", `{"credentials":[],"targets":{}}`, 0600, false}} {
		t.Run(tc.name, func(t *testing.T) {
			if e := os.WriteFile(path, []byte(tc.raw), tc.mode); e != nil {
				t.Fatal(e)
			}
			if e := os.Chmod(path, tc.mode); e != nil {
				t.Fatal(e)
			}
			var value bindingFile
			limit := int64(4096)
			if tc.name == "oversized" {
				limit = 4
			}
			e := decodePrivate(path, limit, &value)
			if (e == nil) != tc.ok {
				t.Fatal(e)
			}
		})
	}
}
func TestDocumentSourceDoesNotAcceptACLOrIdentityAssertions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "documents.json")
	_ = os.WriteFile(path, []byte(`[{"id":"doc","version":"v1","content":"text","allowedPrincipalIds":["anyone"]}]`), 0600)
	var rows []aisecurity.LocalDocument
	if decodePrivate(path, 4096, &rows) == nil {
		t.Fatal("document content source was allowed to override trusted catalog ACL")
	}
}

func TestHTTPDocumentSourceConfiguration(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "source.token")
	publicFile := filepath.Join(dir, "public.token")
	largeFile := filepath.Join(dir, "large.token")
	token := strings.Repeat("d", 32)
	for path, contents := range map[string]string{tokenFile: token, publicFile: token, largeFile: strings.Repeat(" ", 4096) + token} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(publicFile, 0640); err != nil {
		t.Fatal(err)
	}
	endpoint := "https://records.example.invalid/resolve"
	for _, tc := range []struct {
		name, snapshot, endpoint, tokenFile, workspace string
		valid, configured                              bool
	}{
		{name: "local snapshot", snapshot: "documents.json", valid: true},
		{name: "workspace without endpoint", workspace: "pilot"},
		{name: "token without endpoint", tokenFile: tokenFile},
		{name: "both document sources", snapshot: "documents.json", endpoint: endpoint, tokenFile: tokenFile, workspace: "pilot"},
		{name: "missing workspace", endpoint: endpoint, tokenFile: tokenFile},
		{name: "missing token file", endpoint: endpoint, workspace: "pilot"},
		{name: "invalid workspace", endpoint: endpoint, tokenFile: tokenFile, workspace: "another tenant"},
		{name: "nonprivate token", endpoint: endpoint, tokenFile: publicFile, workspace: "pilot"},
		{name: "oversized token file", endpoint: endpoint, tokenFile: largeFile, workspace: "pilot"},
		{name: "production HTTP rejected", endpoint: "http://127.0.0.1/resolve", tokenFile: tokenFile, workspace: "pilot"},
		{name: "fixed TLS source", endpoint: endpoint, tokenFile: tokenFile, workspace: "pilot", valid: true, configured: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolve, err := documentSource(tc.snapshot, tc.endpoint, tc.tokenFile, tc.workspace, false)
			if (err == nil) != tc.valid || (resolve != nil) != tc.configured {
				t.Fatalf("unexpected source setup, configured=%t error=%v", resolve != nil, err)
			}
		})
	}
}

func TestHTTPDocumentSourceUsesWorkspaceBoundAuthorization(t *testing.T) {
	const content = "Synthetic support article"
	const workspace = "pilot"
	identity := aisecurity.Identity{ApplicationID: "support", PrincipalID: "staff"}
	token := strings.Repeat("s", 32)
	var allowed atomic.Bool
	allowed.Store(true)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			aisecurity.Identity
			WorkspaceSlug string   `json:"workspaceSlug"`
			Profile       string   `json:"profile"`
			DocumentIDs   []string `json:"documentIds"`
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&request) != nil ||
			request.Identity != identity || request.WorkspaceSlug != workspace || request.Profile != aisecurity.DocumentSourceProtocolVersion ||
			len(request.DocumentIDs) != 1 || request.DocumentIDs[0] != "article" {
			t.Error("connector sent an unexpected identity or document scope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !allowed.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"applicationId": identity.ApplicationID, "principalId": identity.PrincipalID, "workspaceSlug": workspace,
			"profile": aisecurity.DocumentSourceProtocolVersion,
			"documents": []map[string]any{{"id": "article", "version": "v1", "aclVersion": "acl-v1", "content": content,
				"contentDigest": fmt.Sprintf("%x", sha256.Sum256([]byte(content))), "authorized": true,
				"authorizationExpiresAt": time.Now().Add(time.Minute).UTC()}},
		})
	}))
	t.Cleanup(source.Close)
	tokenFile := filepath.Join(t.TempDir(), "source.token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resolve, err := documentSource("", source.URL, tokenFile, workspace, true)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := resolve(t.Context(), identity, []string{"article"})
	if err != nil || docs["article"].Content != content {
		t.Fatal("authorized document was not resolved", err)
	}
	allowed.Store(false)
	docs, err = resolve(t.Context(), identity, []string{"article"})
	if err == nil || len(docs) != 0 {
		t.Fatal("revoked source authorization still resolved a document")
	}
}
