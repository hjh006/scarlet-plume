package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestFileSourceReadsAuthorizedContentAndRechecksLiveGrants(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "approved")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(root, 0700))
	const content = "# Approved manual\nSupport hours are 09:00 to 17:30.\n"
	const token = "file-source-fixture-authorized-bearer"
	const workspace = "local"
	configPath := filepath.Join(dir, "config.json")
	tokenPath := filepath.Join(dir, "token")
	manual := filepath.Join(root, "manual.md")
	must(os.WriteFile(tokenPath, []byte(token+"\n"), 0600))
	must(os.WriteFile(manual, []byte(content), 0600))
	identity := aisecurity.Identity{ApplicationID: "support", PrincipalID: "approved-reader"}
	initial := grant{grantKey: grantKey{Identity: identity, DocumentID: "manual"},
		AuthorizationExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
	config := fileConfig{
		WorkspaceSlug: workspace, DocumentRoot: root,
		Documents: []document{
			{ID: "manual", Path: "manual.md", Version: "v1", ACLVersion: "acl-v1"},
			{ID: "ungranted", Path: "not-created.md", Version: "v1", ACLVersion: "acl-v1"},
		},
		Grants: []grant{initial},
	}
	save := func(cfg fileConfig) {
		t.Helper()
		payload, err := json.Marshal(cfg)
		must(err)
		replacement := configPath + ".new"
		must(os.WriteFile(replacement, payload, 0600))
		must(os.Rename(replacement, configPath))
	}
	save(config)
	source, err := newSource(configPath, tokenPath)
	must(err)
	t.Cleanup(func() { _ = source.root.Close() })
	server := httptest.NewServer(source.handler())
	t.Cleanup(server.Close)
	resolve, err := aisecurity.NewHTTPDocumentSourceForWorkspace(server.URL+"/resolve", token, workspace, true)
	must(err)

	before := time.Now()
	documents, err := resolve(t.Context(), identity, []string{"manual"})
	must(err)
	manualDoc := documents["manual"]
	if len(documents) != 1 || manualDoc.Content != content || manualDoc.Version != "v1" || manualDoc.ACLVersion != "acl-v1" ||
		manualDoc.AuthorizationExpiresAt == nil || !manualDoc.AuthorizationExpiresAt.After(before) ||
		manualDoc.AuthorizationExpiresAt.After(time.Now().Add(maxLease)) {
		t.Fatal("actual file body, revisions or lease did not match")
	}

	denied := func(subject aisecurity.Identity, ids ...string) {
		t.Helper()
		docs, err := resolve(t.Context(), subject, ids)
		if len(docs) != 0 || err == nil || err.Error() != "document_source_access_denied" {
			t.Fatal("expected a specific source ACL denial", err)
		}
	}
	denied(aisecurity.Identity{ApplicationID: "support", PrincipalID: "other-reader"}, "manual")
	denied(aisecurity.Identity{ApplicationID: "other-app", PrincipalID: "approved-reader"}, "manual")

	// A requested unavailable file must never be opened before all ACLs have passed.
	must(os.Remove(manual))
	denied(identity, "manual", "ungranted")
	must(os.WriteFile(manual, []byte(content), 0600))

	config.Grants = nil
	save(config)
	denied(identity, "manual")
	initial.AuthorizationExpiresAt = time.Now().UTC().Add(-time.Minute)
	config.Grants = []grant{initial}
	save(config)
	denied(identity, "manual")

	initial.AuthorizationExpiresAt = time.Now().UTC().Add(20 * time.Second).Truncate(time.Millisecond)
	config.Grants = []grant{initial}
	save(config)
	documents, err = resolve(t.Context(), identity, []string{"manual"})
	must(err)
	if got := documents["manual"].AuthorizationExpiresAt; got == nil || !got.Equal(initial.AuthorizationExpiresAt) {
		t.Fatal("response extended the authorization grant")
	}

	body, err := json.Marshal(resolveRequest{
		Identity: identity, WorkspaceSlug: workspace, Profile: aisecurity.DocumentSourceProtocolVersion, DocumentIDs: []string{"manual"},
	})
	must(err)
	request := httptest.NewRequest(http.MethodPost, "/resolve", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer unexpected")
	response := httptest.NewRecorder()
	source.handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), content) {
		t.Fatal("response to unmatched bearer")
	}

	must(os.WriteFile(manual, bytes.Repeat([]byte("x"), maxDocumentBytes+1), 0600))
	docs, err := resolve(t.Context(), identity, []string{"manual"})
	if err == nil || len(docs) != 0 {
		t.Fatal("source returned an oversized file")
	}

	// Atomic file updates within the same root are supported with a new version.
	const newContent = "# Updated manual\nSupport hours are 09:30 to 18:00.\n"
	must(os.WriteFile(manual+".new", []byte(newContent), 0600))
	must(os.Rename(manual+".new", manual))
	config.Documents[0].Version = "v2"
	config.Grants[0].AuthorizationExpiresAt = time.Now().UTC().Add(time.Minute)
	save(config)
	documents, err = resolve(t.Context(), identity, []string{"manual"})
	must(err)
	if documents["manual"].Content != newContent || documents["manual"].Version != "v2" {
		t.Fatal("atomic same-root update was not adopted")
	}

	// Replacing the directory at the same configuration path must not silently
	// retain access to the old file tree through the open root descriptor.
	must(os.Rename(root, root+".previous"))
	must(os.Mkdir(root, 0700))
	must(os.WriteFile(manual, []byte(content), 0600))
	docs, err = resolve(t.Context(), identity, []string{"manual"})
	if err == nil || len(docs) != 0 {
		t.Fatal("source continued serving after the root directory was replaced")
	}
}

func TestUnchangedFileDetectsSameSizeModification(t *testing.T) {
	name := filepath.Join(t.TempDir(), "manual.md")
	if err := os.WriteFile(name, []byte("part one"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("part two"), 0600); err != nil {
		t.Fatal(err)
	}
	modifiedAt := first.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(name, modifiedAt, modifiedAt); err != nil {
		t.Fatal(err)
	}
	next, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(first, next) || first.Size() != next.Size() || unchangedFile(first, next) {
		t.Fatal("same-size update was not detected")
	}
}
