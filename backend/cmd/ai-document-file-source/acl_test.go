package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

func TestFileSourceGroupedACLThroughGateway(t *testing.T) {
	const (
		workspace  = "acl-fixture"
		app        = "support"
		parentBody = "Fixture parent manual"
		chunkBody  = "Fixture authorized chapter"
		modelBody  = "Fixture model answer"
		token      = "synthetic-source-credential-for-local-fixture"
		aliceToken = "synthetic-alice-credential-for-local-fixture"
		bobToken   = "synthetic-bob-credential-for-local-fixture"
		eveToken   = "synthetic-eve-credential-for-local-fixture"
	)
	dir := t.TempDir()
	root := filepath.Join(dir, "documents")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(root, 0700))
	must(os.WriteFile(filepath.Join(root, "manual.txt"), []byte(parentBody), 0600))
	must(os.WriteFile(filepath.Join(root, "chapter.txt"), []byte(chunkBody), 0600))
	configPath, tokenPath := filepath.Join(dir, "source.json"), filepath.Join(dir, "token")
	must(os.WriteFile(tokenPath, []byte(token), 0600))
	identity := func(principal string) aisecurity.Identity {
		return aisecurity.Identity{ApplicationID: app, PrincipalID: principal}
	}
	alice, bob, eve := identity("alice"), identity("bob"), identity("eve")
	wrongApp := aisecurity.Identity{ApplicationID: "another-app", PrincipalID: "alice"}
	shorter := time.Now().UTC().Add(45 * time.Second).Truncate(time.Millisecond)
	longer := shorter.Add(time.Minute)
	sourceConfig := fileConfig{
		WorkspaceSlug: workspace, DocumentRoot: root,
		Documents: []document{
			{ID: "manual", Path: "manual.txt", Version: "v1", ACLVersion: "acl-v1", ParentID: "support-handbooks"},
			{ID: "chapter", Path: "chapter.txt", Version: "chapter-v1", ACLVersion: "acl-v1", ParentID: "manual", ParentVersion: "v1"},
		},
		Grants: []grant{
			{grantKey: grantKey{Identity: eve, DocumentID: "chapter"}, AuthorizationExpiresAt: longer},
		},
		Access: &fileACL{
			Folders: []aclFolder{{ID: "company"}, {ID: "support-handbooks", ParentID: "company"}},
			Identities: []sourceIdentity{
				{Identity: alice, SubjectID: "directory-a"},
				{Identity: bob, SubjectID: "directory-b"},
				{Identity: eve, SubjectID: "directory-e"},
				{Identity: wrongApp, SubjectID: "directory-a"},
			},
			Groups: []aclGroup{{ID: "staff", SubjectIDs: []string{"directory-a", "directory-b"}}},
			Rules: []aclRule{
				{aclScope: aclScope{app, "company"}, GroupID: "staff", Effect: "allow", AuthorizationExpiresAt: shorter},
				{aclScope: aclScope{app, "chapter"}, GroupID: "staff", Effect: "allow", AuthorizationExpiresAt: longer},
			},
		},
	}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(sourceConfig)
		must(err)
		must(os.WriteFile(configPath+".new", raw, 0600))
		must(os.Rename(configPath+".new", configPath))
	}
	save()
	source, err := newSource(configPath, tokenPath)
	must(err)
	t.Cleanup(func() { _ = source.root.Close() })
	sourceHTTP := httptest.NewServer(source.handler())
	t.Cleanup(sourceHTTP.Close)
	resolve, err := aisecurity.NewHTTPDocumentSourceForWorkspace(sourceHTTP.URL+"/resolve", token, workspace, true)
	must(err)
	docs, err := resolve(t.Context(), alice, []string{"chapter"})
	must(err)
	if doc := docs["chapter"]; len(docs) != 1 || doc.Content != chunkBody ||
		doc.AuthorizationExpiresAt == nil || !doc.AuthorizationExpiresAt.Equal(shorter) {
		t.Fatal("inherited chunk release was not bounded by the parent lease")
	}
	if docs, err := resolve(t.Context(), wrongApp, []string{"chapter"}); err == nil || len(docs) != 0 {
		t.Fatal("source resolved the same principal under a different application")
	}

	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body struct {
			Messages []struct{ Content string }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		var injected, blockedCall bool
		for _, message := range body.Messages {
			injected = injected || strings.Contains(message.Content, chunkBody)
			blockedCall = blockedCall || strings.Contains(message.Content, "wait for source change")
			if strings.Contains(message.Content, parentBody) {
				t.Error("reading a chunk sent the entire parent to the model")
			}
		}
		if !injected {
			t.Error("real authorized chapter content was not included")
		}
		if blockedCall {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"object":"chat.completion","model":"enterprise","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`, modelBody)
	}))
	t.Cleanup(upstream.Close)
	hash := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	catalog := aisecurity.DefaultConfig()
	catalog.Applications = []aisecurity.Application{
		{ID: app, Name: "Support", Enabled: true, PrincipalIDs: []string{"alice", "bob", "eve"},
			DocumentIDs: []string{"manual", "chapter"}, ModelIDs: []string{"enterprise"}},
	}
	for _, principal := range []string{"alice", "bob", "eve"} {
		catalog.Principals = append(catalog.Principals, aisecurity.Principal{
			ID: principal, Enabled: true, ApplicationIDs: []string{app},
		})
	}
	catalog.Documents = []aisecurity.Document{
		{ID: "manual", Version: "v1", ACLVersion: "acl-v1", KnowledgeBaseID: "kb", Enabled: true,
			AllowedPrincipalIDs: []string{"alice", "bob", "eve"}, IntegrityDigest: hash(parentBody)},
		{ID: "chapter", Version: "chapter-v1", ACLVersion: "acl-v1", KnowledgeBaseID: "kb", Enabled: true,
			AllowedPrincipalIDs: []string{"alice", "bob", "eve"}, IntegrityDigest: hash(chunkBody)},
	}
	catalog.Models = []aisecurity.Model{{ID: "enterprise", Enabled: true, EndpointRef: "model", Region: "CN",
		AllowedApplicationIDs: []string{app}, ResponseFormat: "openai_chat"}}
	catalog.Policy.AllowedModelRegions = []string{"CN"}
	catalog.Policy.RequirePinnedSourceContent = true
	var published atomic.Pointer[aisecurity.Config]
	published.Store(&catalog)
	journal, err := aisecurity.OpenReplayJournal(filepath.Join(dir, "journal.jsonl"))
	must(err)
	t.Cleanup(func() { _ = journal.Close() })
	cache := &fixtureModelCache{}
	var receiptsMu sync.Mutex
	var receipts []aisecurity.AuditRecord
	gateway, err := aisecurity.NewGateway(aisecurity.GatewayOptions{Runtime: aisecurity.RuntimeOptions{
		Catalog: func(context.Context) (aisecurity.Config, error) { return *published.Load(), nil },
		Credentials: []aisecurity.Credential{
			{TokenHash: hash(aliceToken), Identity: alice},
			{TokenHash: hash(bobToken), Identity: bob},
			{TokenHash: hash(eveToken), Identity: eve},
		},
		ResolveDocuments: resolve,
		Targets:          map[string]aisecurity.Target{"model": {URL: upstream.URL}},
		Journal:          journal,
		Audit: func(_ context.Context, record aisecurity.AuditRecord) error {
			receiptsMu.Lock()
			defer receiptsMu.Unlock()
			receipts = append(receipts, record)
			return nil
		},
		Cache: cache, AllowLoopback: true,
	}})
	must(err)
	gatewayHTTP := httptest.NewServer(gateway)
	t.Cleanup(gatewayHTTP.Close)

	type result struct {
		code int
		body string
		hit  bool
		err  error
	}
	var seq atomic.Uint32
	request := func(credential, kind, prompt string, ids ...string) result {
		now := time.Now().UTC()
		in := aisecurity.RuntimeRequest{
			RequestID: fmt.Sprintf("fixture-request-%08d", seq.Add(1)), Kind: kind, DocumentIDs: ids,
			IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		}
		if kind == "model" {
			in.ModelID = "enterprise"
			in.Input = fmt.Sprintf(`{"messages":[{"role":"user","content":%q}]}`, prompt)
		}
		data, err := json.Marshal(in)
		if err != nil {
			return result{err: err}
		}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gatewayHTTP.URL+"/v1/execute", bytes.NewReader(data))
		if err != nil {
			return result{err: err}
		}
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(r)
		if err != nil {
			return result{err: err}
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return result{code: res.StatusCode, hit: res.Header.Get("X-Scarlet-Cache") == "hit", body: string(body), err: err}
	}
	assert := func(got result, code int, contains string) {
		t.Helper()
		if got.err != nil || got.code != code || (contains != "" && !strings.Contains(got.body, contains)) {
			t.Fatalf("wanted status %d and %q, got %+v", code, contains, got)
		}
		if code >= 400 && (strings.Contains(got.body, parentBody) || strings.Contains(got.body, chunkBody) || strings.Contains(got.body, modelBody)) {
			t.Fatal("denied response released source or model content")
		}
	}

	resultAlice := request(aliceToken, "rag", "", "chapter")
	assert(resultAlice, 200, chunkBody)
	if strings.Contains(resultAlice.body, parentBody) {
		t.Fatal("returning a chunk released its entire parent")
	}
	assert(request(bobToken, "rag", "", "manual", "chapter"), 200, parentBody)
	assert(request(eveToken, "rag", "", "chapter"), 403, "document_source_access_denied")
	assert(request(eveToken, "model", "not allowed", "chapter"), 403, "document_source_access_denied")
	if calls.Load() != 0 {
		t.Fatal("a source ACL denial dispatched a model request")
	}

	assert(request(aliceToken, "model", "same request", "chapter"), 200, modelBody)
	cached := request(aliceToken, "model", "same request", "chapter")
	assert(cached, 200, modelBody)
	if !cached.hit || calls.Load() != 1 {
		t.Fatal("the fixture did not prove an existing cache hit")
	}

	inFlight := make(chan result, 1)
	go func() { inFlight <- request(aliceToken, "model", "wait for source change", "chapter") }()
	select {
	case <-started:
	case got := <-inFlight:
		t.Fatalf("request finished before reaching the provider: %+v", got)
	case <-time.After(5 * time.Second):
		t.Fatal("authorized request never reached the model")
	}
	// Remove only Alice's source group membership under the same published ACL revision.
	sourceConfig.Access.Groups[0].SubjectIDs = []string{"directory-b"}
	save()
	unblock()
	assert(<-inFlight, 403, "")
	assert(request(aliceToken, "model", "same request", "chapter"), 403, "document_source_access_denied")
	if calls.Load() != 2 {
		t.Fatal("a request after revocation contacted the model")
	}
	assert(request(bobToken, "rag", "", "manual", "chapter"), 200, parentBody)

	// Updating the shared ACL revision invalidates both document metadata pins.
	for i := range sourceConfig.Documents {
		sourceConfig.Documents[i].ACLVersion = "acl-v2"
	}
	save()
	for _, id := range []string{"manual", "chapter"} {
		assert(request(bobToken, "rag", "", id), 409, "document_source_acl_changed")
	}
	next := catalog
	next.Documents = append([]aisecurity.Document(nil), catalog.Documents...)
	for i := range next.Documents {
		next.Documents[i].ACLVersion = "acl-v2"
	}
	published.Store(&next)
	assert(request(bobToken, "rag", "", "manual", "chapter"), 200, chunkBody)
	// A lower-level allow, or an exact old grant, cannot override a matching deny.
	sourceConfig.Access.Rules = append(sourceConfig.Access.Rules, aclRule{
		aclScope: aclScope{app, "support-handbooks"}, SubjectID: "directory-b", Effect: "deny",
	})
	save()
	assert(request(bobToken, "rag", "", "manual", "chapter"), 403, "document_source_access_denied")

	receiptsMu.Lock()
	defer receiptsMu.Unlock()
	var hadAllowedChapter, hadDeniedChapter bool
	for _, receipt := range receipts {
		if receipt.Stage == "completed" && receipt.Decision.PrincipalID == "bob" && receipt.Decision.Outcome == "allow" && len(receipt.Decision.SourceDigests) > 0 {
			hadAllowedChapter = true
		}
		if receipt.Decision.PrincipalID == "alice" && receipt.Decision.Code == "document_source_access_denied" && !receipt.Execution.Attempted {
			hadDeniedChapter = true
		}
		raw, err := json.Marshal(receipt)
		must(err)
		if strings.Contains(string(raw), chunkBody) || strings.Contains(string(raw), parentBody) {
			t.Fatal("runtime receipt exposed source content")
		}
	}
	if !hadAllowedChapter || !hadDeniedChapter {
		t.Fatal("expected source evidence and denial receipts")
	}
}

type fixtureModelCache struct {
	mu     sync.Mutex
	values map[aisecurity.ModelCacheScope][]byte
}

func (c *fixtureModelCache) Get(_ context.Context, scope aisecurity.ModelCacheScope) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	body, ok := c.values[scope]
	return body, ok, nil
}

func (c *fixtureModelCache) Put(_ context.Context, scope aisecurity.ModelCacheScope, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.values == nil {
		c.values = map[aisecurity.ModelCacheScope][]byte{}
	}
	c.values[scope] = bytes.Clone(data)
	return nil
}

func TestFoldersAndChunksRejectAmbiguousAuthority(t *testing.T) {
	for _, name := range []string{"cycle", "unknown parent", "stale chunk", "different shared ACL", "file as folder parent"} {
		t.Run(name, func(t *testing.T) {
			parent := document{ID: "manual", ParentID: "handbooks", Version: "v1", ACLVersion: "acl-v1"}
			chunk := document{ID: "chunk", ParentID: "manual", ParentVersion: "v1", Version: "v1", ACLVersion: "acl-v1"}
			folder := aclFolder{ID: "handbooks"}
			switch name {
			case "cycle":
				folder.ParentID = "handbooks"
			case "unknown parent":
				folder.ParentID = "unknown"
			case "stale chunk":
				chunk.ParentVersion = "old"
			case "different shared ACL":
				chunk.ACLVersion = "old"
			case "file as folder parent":
				folder.ParentID = "manual"
			}
			cfg := sourceConfig{documents: map[string]document{"manual": parent, "chunk": chunk}}
			if cfg.indexACL(&fileACL{Folders: []aclFolder{folder}}) == nil {
				t.Fatal("accepted an invalid ACL hierarchy")
			}
		})
	}
}
