// ai-document-file-source serves explicitly granted UTF-8 files to Scarlet runtimes.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

const (
	maxConfigBytes   = 1 << 20
	maxRequestBytes  = 16 << 10
	maxDocumentBytes = 1 << 20
	maxTotalBytes    = 4 << 20
	maxResponseBytes = 8 << 20
	maxDocuments     = 64
	maxLease         = time.Minute
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)

type document struct {
	ID            string `json:"id"`
	Path          string `json:"path"`
	Version       string `json:"version"`
	ACLVersion    string `json:"aclVersion"`
	ParentID      string `json:"parentId,omitempty"`
	ParentVersion string `json:"parentVersion,omitempty"`
}

type grantKey struct {
	aisecurity.Identity
	DocumentID string `json:"documentId"`
}

type grant struct {
	grantKey
	AuthorizationExpiresAt time.Time `json:"authorizationExpiresAt"`
}

type fileConfig struct {
	WorkspaceSlug string     `json:"workspaceSlug"`
	DocumentRoot  string     `json:"documentRoot"`
	Documents     []document `json:"documents"`
	Grants        []grant    `json:"grants"`
	Access        *fileACL   `json:"access,omitempty"`
}

type sourceConfig struct {
	workspace string
	root      string
	documents map[string]document
	grants    map[grantKey]time.Time
	access    sourceACL
	fileInfo  fs.FileInfo
}

type resolveRequest struct {
	aisecurity.Identity
	WorkspaceSlug string   `json:"workspaceSlug"`
	Profile       string   `json:"profile"`
	DocumentIDs   []string `json:"documentIds"`
}

type resolvedDocument struct {
	ID                     string    `json:"id"`
	Version                string    `json:"version"`
	ACLVersion             string    `json:"aclVersion"`
	Content                string    `json:"content"`
	ContentDigest          string    `json:"contentDigest"`
	Authorized             bool      `json:"authorized"`
	AuthorizationExpiresAt time.Time `json:"authorizationExpiresAt"`
}

type resolveResponse struct {
	aisecurity.Identity
	WorkspaceSlug string             `json:"workspaceSlug"`
	Profile       string             `json:"profile"`
	Documents     []resolvedDocument `json:"documents"`
}

type fileSource struct {
	configPath string
	workspace  string
	rootPath   string
	rootInfo   fs.FileInfo
	root       *os.Root
	bearerHash [sha256.Size]byte
	slots      chan struct{}
}

func unchangedFile(before, after fs.FileInfo) bool {
	return os.SameFile(before, after) && before.Mode() == after.Mode() &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func readPrivate(path string, limit int64) ([]byte, fs.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() > limit {
		return nil, nil, errors.New("required private bounded file unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, errors.New("required private bounded file unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || info.Mode().Perm()&0077 != 0 {
		return nil, nil, errors.New("private file changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, nil, errors.New("invalid private file size")
	}
	after, err := os.Lstat(path)
	if err != nil || !unchangedFile(info, after) || int64(len(raw)) != info.Size() {
		return nil, nil, errors.New("private file changed while reading")
	}
	return raw, after, nil
}

func checkJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		keys := make(map[string]struct{})
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			text, ok := key.(string)
			if !ok {
				return errors.New("invalid JSON key")
			}
			normalized := strings.ToLower(text)
			if _, duplicate := keys[normalized]; duplicate {
				return errors.New("duplicate JSON key")
			}
			keys[normalized] = struct{}{}
			if err := checkJSON(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := checkJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func decodeJSON(raw []byte, value any) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid JSON encoding")
	}
	tokens := json.NewDecoder(bytes.NewReader(raw))
	tokens.UseNumber()
	if err := checkJSON(tokens, 0); err != nil {
		return err
	}
	if _, err := tokens.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value)
}

func readConfig(path string) (sourceConfig, error) {
	raw, info, err := readPrivate(path, maxConfigBytes)
	if err != nil {
		return sourceConfig{}, err
	}
	var cfg fileConfig
	if err := decodeJSON(raw, &cfg); err != nil || !identifier.MatchString(cfg.WorkspaceSlug) ||
		!filepath.IsAbs(cfg.DocumentRoot) || len(cfg.Documents) > 512 || len(cfg.Grants) > 4096 {
		return sourceConfig{}, errors.New("invalid document source configuration")
	}
	out := sourceConfig{
		workspace: cfg.WorkspaceSlug, root: cfg.DocumentRoot, fileInfo: info,
		documents: make(map[string]document, len(cfg.Documents)), grants: make(map[grantKey]time.Time, len(cfg.Grants)),
	}
	for _, doc := range cfg.Documents {
		if !identifier.MatchString(doc.ID) || !identifier.MatchString(doc.Version) || !identifier.MatchString(doc.ACLVersion) ||
			doc.Path == "." || len(doc.Path) > 1024 || !fs.ValidPath(doc.Path) ||
			strings.Contains(doc.Path, "\\") || strings.IndexFunc(doc.Path, unicode.IsControl) >= 0 || out.documents[doc.ID].ID != "" {
			return sourceConfig{}, errors.New("invalid or duplicate document configuration")
		}
		out.documents[doc.ID] = doc
	}
	for _, lease := range cfg.Grants {
		if !identifier.MatchString(lease.ApplicationID) || !identifier.MatchString(lease.PrincipalID) ||
			out.documents[lease.DocumentID].ID == "" || lease.AuthorizationExpiresAt.IsZero() {
			return sourceConfig{}, errors.New("invalid document grant")
		}
		if _, exists := out.grants[lease.grantKey]; exists {
			return sourceConfig{}, errors.New("duplicate document grant")
		}
		out.grants[lease.grantKey] = lease.AuthorizationExpiresAt
	}
	if err := out.indexACL(cfg.Access); err != nil {
		return sourceConfig{}, err
	}
	return out, nil
}

func newSource(configPath, tokenPath string) (*fileSource, error) {
	rawToken, _, err := readPrivate(tokenPath, 1024)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(string(rawToken))
	if len(token) < 32 || len(token) > 512 || strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return nil, errors.New("invalid private document source bearer")
	}
	cfg, err := readConfig(configPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.root)
	if err != nil || !info.IsDir() {
		return nil, errors.New("document root must be a directory")
	}
	root, err := os.OpenRoot(cfg.root)
	if err != nil {
		return nil, errors.New("could not open document root")
	}
	openedRoot, err := root.Stat(".")
	if err != nil || !os.SameFile(info, openedRoot) {
		_ = root.Close()
		return nil, errors.New("document root changed while opening")
	}
	return &fileSource{
		configPath: configPath, workspace: cfg.workspace, rootPath: cfg.root, rootInfo: openedRoot, root: root,
		bearerHash: sha256.Sum256([]byte("Bearer " + token)), slots: make(chan struct{}, 8),
	}, nil
}

func (s *fileSource) currentConfig() (sourceConfig, error) {
	cfg, err := readConfig(s.configPath)
	if err != nil || cfg.workspace != s.workspace || cfg.root != s.rootPath {
		return sourceConfig{}, errors.New("document source configuration unavailable")
	}
	info, err := os.Lstat(s.rootPath)
	if err != nil || !info.IsDir() || !os.SameFile(s.rootInfo, info) {
		return sourceConfig{}, errors.New("document root changed")
	}
	return cfg, nil
}

func (s *fileSource) readDocument(path string, limit int64) ([]byte, error) {
	name, err := filepath.Localize(path)
	if err != nil {
		return nil, err
	}
	before, err := s.root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, errors.New("document unavailable within size limit")
	}
	file, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("document changed while opening")
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(content)) > limit || !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		return nil, errors.New("document is not bounded UTF-8 text")
	}
	after, err := s.root.Lstat(name)
	if err != nil || !unchangedFile(info, after) || int64(len(content)) != info.Size() {
		return nil, errors.New("document changed while reading")
	}
	return content, nil
}

func (s *fileSource) resolve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || len(headers[0]) > 519 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "document source credential required", http.StatusUnauthorized)
		return
	}
	digest := sha256.Sum256([]byte(headers[0]))
	if subtle.ConstantTimeCompare(digest[:], s.bearerHash[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "document source credential required", http.StatusUnauthorized)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "document source busy", http.StatusServiceUnavailable)
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || r.Header.Get("Content-Encoding") != "" || r.URL.RawQuery != "" {
		http.Error(w, "invalid resolve request", http.StatusBadRequest)
		return
	}
	var in resolveRequest
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil || decodeJSON(raw, &in) != nil || in.Profile != aisecurity.DocumentSourceProtocolVersion ||
		!identifier.MatchString(in.WorkspaceSlug) || !identifier.MatchString(in.ApplicationID) || !identifier.MatchString(in.PrincipalID) ||
		len(in.DocumentIDs) == 0 || len(in.DocumentIDs) > maxDocuments {
		http.Error(w, "invalid resolve request", http.StatusBadRequest)
		return
	}
	if in.WorkspaceSlug != s.workspace {
		http.Error(w, "document access denied", http.StatusForbidden)
		return
	}
	cfg, err := s.currentConfig()
	if err != nil {
		http.Error(w, "document source configuration unavailable", http.StatusServiceUnavailable)
		return
	}

	now := time.Now()
	expires := make(map[string]time.Time, len(in.DocumentIDs))
	for _, id := range in.DocumentIDs {
		if _, duplicate := expires[id]; !identifier.MatchString(id) || duplicate {
			http.Error(w, "invalid document selection", http.StatusBadRequest)
			return
		}
		expiry := cfg.permissionExpiry(in.Identity, id, now)
		if !expiry.After(now) {
			http.Error(w, "document access denied", http.StatusForbidden)
			return
		}
		expires[id] = expiry
	}

	out := resolveResponse{
		Identity: in.Identity, WorkspaceSlug: s.workspace, Profile: aisecurity.DocumentSourceProtocolVersion,
		Documents: make([]resolvedDocument, 0, len(in.DocumentIDs)),
	}
	total := 0
	for _, id := range in.DocumentIDs {
		if r.Context().Err() != nil {
			return
		}
		doc := cfg.documents[id]
		raw, err := s.readDocument(doc.Path, int64(min(maxDocumentBytes, maxTotalBytes-total)))
		if err != nil {
			http.Error(w, "document unavailable", http.StatusServiceUnavailable)
			return
		}
		total += len(raw)
		sum := sha256.Sum256(raw)
		out.Documents = append(out.Documents, resolvedDocument{
			ID: id, Version: doc.Version, ACLVersion: doc.ACLVersion, Content: string(raw),
			ContentDigest: hex.EncodeToString(sum[:]), Authorized: true,
		})
	}

	// Detect ACL replacement while files were read. A fresh request can confirm
	// the new scope without releasing any content under the former one.
	confirmed, err := s.currentConfig()
	if err != nil {
		http.Error(w, "document source configuration unavailable", http.StatusServiceUnavailable)
		return
	}
	now = time.Now()
	releaseBefore := now.Add(maxLease)
	for i := range out.Documents {
		doc := &out.Documents[i]
		grant := confirmed.permissionExpiry(in.Identity, doc.ID, now)
		if !grant.After(now) || confirmed.documents[doc.ID] != cfg.documents[doc.ID] {
			http.Error(w, "document access denied", http.StatusForbidden)
			return
		}
		lease := expires[doc.ID]
		if grant.Before(lease) {
			lease = grant
		}
		if limit := now.Add(maxLease); limit.Before(lease) {
			lease = limit
		}
		if !lease.After(now) {
			http.Error(w, "document access denied", http.StatusForbidden)
			return
		}
		doc.AuthorizationExpiresAt = lease.UTC()
		if lease.Before(releaseBefore) {
			releaseBefore = lease
		}
	}

	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil || body.Len() > maxResponseBytes {
		http.Error(w, "document response exceeds size limit", http.StatusServiceUnavailable)
		return
	}
	if r.Context().Err() == nil {
		// Encoding large documents may outlast a lease or an atomic policy swap.
		info, err := os.Lstat(s.configPath)
		if err != nil || !unchangedFile(confirmed.fileInfo, info) || !releaseBefore.After(time.Now()) {
			http.Error(w, "document access denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = body.WriteTo(w)
	}
}

func (s *fileSource) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /resolve", s.resolve)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func run() error {
	config := flag.String("config", "", "private file-source JSON configuration")
	token := flag.String("token-file", "", "private source bearer file")
	listen := flag.String("listen", "127.0.0.1:8901", "listen address")
	local := flag.Bool("local", false, "permit HTTP on a literal loopback interface")
	cert := flag.String("tls-cert", "", "TLS certificate path")
	key := flag.String("tls-key", "", "TLS private key path")
	flag.Parse()
	if flag.NArg() != 0 || *config == "" || *token == "" {
		return errors.New("provide config and token-file")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return errors.New("invalid listen address")
	}
	if *local && (!net.ParseIP(host).IsLoopback() || *cert != "" || *key != "") {
		return errors.New("local HTTP requires a literal loopback listen address")
	}
	if !*local && (*cert == "" || *key == "") {
		return errors.New("HTTPS requires tls-cert and tls-key")
	}
	source, err := newSource(*config, *token)
	if err != nil {
		return err
	}
	defer source.root.Close()
	server := &http.Server{
		Addr: *listen, Handler: source.handler(), ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 9 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if *local {
		return server.ListenAndServe()
	}
	return server.ListenAndServeTLS(*cert, *key)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
