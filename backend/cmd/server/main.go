package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hjh006/scarlet-plume/backend/internal/classificationai"
	"github.com/hjh006/scarlet-plume/backend/internal/httpapi"
	"github.com/hjh006/scarlet-plume/backend/internal/managed"
	"github.com/hjh006/scarlet-plume/backend/internal/store"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,59}$`)

func main() {
	if err := run(); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func run() error {
	mode := flag.String("mode", "serve", "serve, migrate, bootstrap, or add-reviewer")
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	web := flag.String("web", "", "path to built Vue dist (optional)")
	allowLoopback := flag.Bool("allow-insecure-loopback", false, "allow a localhost HTTP origin and plaintext PostgreSQL on literal loopback only")
	localDocker := flag.Bool("local-docker", false, "use the loopback-published Docker preview and its private database")
	localDockerHTTPS := flag.Bool("local-docker-https", false, "serve a loopback-published HTTPS companion with the local Docker database and no background workers")
	tlsCert := flag.String("tls-cert", "", "HTTPS companion server certificate")
	tlsKey := flag.String("tls-key", "", "HTTPS companion server private key")
	flag.Parse()
	switch *mode {
	case "serve", "migrate", "bootstrap", "add-reviewer":
	default:
		return errors.New("mode must be serve, migrate, bootstrap, or add-reviewer")
	}

	origin := envDefault("SCARLET_ORIGIN", "http://127.0.0.1:5173")
	var secure bool
	var err error
	if *localDockerHTTPS {
		if *mode != "serve" || *localDocker || *allowLoopback || *tlsCert == "" || *tlsKey == "" {
			return errors.New("local Docker HTTPS requires serve mode, a certificate and a key, and a separate listener")
		}
		if err := validateLocalDockerHTTPSOrigin(origin, *addr); err != nil {
			return err
		}
		secure = true
	} else if *tlsCert != "" || *tlsKey != "" {
		return errors.New("TLS files require local Docker HTTPS companion mode")
	} else if *mode == "serve" || *localDocker {
		secure, err = validateOrigin(origin, *addr, *localDocker, *allowLoopback)
		if err != nil {
			return err
		}
	}

	dsn := os.Getenv("SCARLET_DB_DSN")
	var poolConfig *pgxpool.Config
	if *localDocker || *localDockerHTTPS {
		poolConfig, err = store.LocalDockerPostgresConfig(dsn)
	} else {
		poolConfig, err = store.PostgresConfig(dsn, *allowLoopback)
	}
	if err != nil {
		return err
	}
	poolConfig.ConnConfig.RuntimeParams["application_name"] = "scarlet-plume-go"
	poolConfig.MaxConns = 10

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return errors.New("could not open database connection pool")
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return errors.New("could not connect to PostgreSQL; check database access and TLS")
	}

	st := store.New(pool)
	switch *mode {
	case "migrate":
		if err := st.Migrate(ctx); err != nil {
			return errors.New("could not apply Scarlet Plume database migrations")
		}
		slog.Info("Scarlet Plume database migrated")
		return nil
	case "bootstrap":
		return bootstrap(ctx, st)
	case "add-reviewer":
		return addReviewer(ctx, st)
	default:
		var manager *managed.Manager
		if key := os.Getenv("SCARLET_MANAGED_PG_KEY"); key != "" && !*localDockerHTTPS {
			manager, err = managed.New(st, key, os.Getenv("SCARLET_MANAGED_PG_HOSTS"), *localDocker)
			if err != nil {
				return err
			}
		}
		return serve(st, *addr, *web, origin, secure, manager, *tlsCert, *tlsKey)
	}
}

func bootstrap(ctx context.Context, st *store.Store) error {
	username := strings.TrimSpace(os.Getenv("SCARLET_BOOTSTRAP_USER"))
	slug := os.Getenv("SCARLET_BOOTSTRAP_WORKSPACE")
	name := strings.TrimSpace(os.Getenv("SCARLET_BOOTSTRAP_WORKSPACE_NAME"))
	if username == "" || utf8.RuneCountInString(username) > 80 || strings.IndexFunc(username, unicode.IsControl) >= 0 ||
		!slugPattern.MatchString(slug) || name == "" || utf8.RuneCountInString(name) > 100 ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("provide valid SCARLET_BOOTSTRAP_USER, SCARLET_BOOTSTRAP_WORKSPACE, and SCARLET_BOOTSTRAP_WORKSPACE_NAME")
	}
	hash, err := httpapi.HashPassword(os.Getenv("SCARLET_BOOTSTRAP_PASSWORD"))
	if err != nil {
		return err
	}
	if err := st.Bootstrap(ctx, username, hash, slug, name); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return errors.New("workspace already has a different owner")
		}
		return errors.New("could not initialize the workspace; apply migrations first")
	}
	slog.Info("workspace owner initialized", "workspace", slug)
	return nil
}

func addReviewer(ctx context.Context, st *store.Store) error {
	username := strings.TrimSpace(os.Getenv("SCARLET_REVIEWER_USER"))
	slug := os.Getenv("SCARLET_BOOTSTRAP_WORKSPACE")
	if username == "" || utf8.RuneCountInString(username) > 80 || strings.IndexFunc(username, unicode.IsControl) >= 0 ||
		!slugPattern.MatchString(slug) {
		return errors.New("provide a valid SCARLET_REVIEWER_USER and SCARLET_BOOTSTRAP_WORKSPACE")
	}
	hash, err := httpapi.HashPassword(os.Getenv("SCARLET_REVIEWER_PASSWORD"))
	if err != nil {
		return err
	}
	if err := st.ProvisionReviewer(ctx, slug, username, hash); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			return errors.New("choose a separate username for the reviewer")
		case errors.Is(err, store.ErrNotFound):
			return errors.New("workspace not found; bootstrap it first")
		default:
			return errors.New("could not provision reviewer")
		}
	}
	slog.Info("workspace reviewer provisioned", "workspace", slug)
	return nil
}

func validateOrigin(origin, addr string, localDocker, allowLoopback bool) (bool, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" {
		return false, errors.New("SCARLET_ORIGIN must be a single HTTPS origin or a literal loopback development origin")
	}
	// Keep localhost canonical: browsers lowercase DNS names in Origin headers,
	// while the configured origin is also used for an exact CSRF comparison.
	localhost := u.Hostname() == "localhost" && (localDocker || allowLoopback)
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname()) && !localhost) {
		return false, errors.New("HTTP origins require literal loopback, or canonical localhost with an explicit development flag")
	}
	if u.Scheme == "http" && localhost && u.Host != "localhost" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 || u.Host != "localhost:"+strconv.Itoa(port) {
			return false, errors.New("localhost origin requires a canonical TCP port")
		}
	}
	if localDocker && (u.Scheme != "http" || u.Hostname() != "127.0.0.1" && !localhost) {
		return false, errors.New("local Docker requires an HTTP origin on 127.0.0.1 or canonical localhost")
	}
	if u.Scheme == "http" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || (!loopback(host) && !(localDocker && addr == "0.0.0.0:8080")) {
			return false, errors.New("development HTTP may listen only on loopback or the Compose container port")
		}
	}
	return u.Scheme == "https", nil
}

func validateLocalDockerHTTPSOrigin(origin, addr string) error {
	secure, err := validateOrigin(origin, addr, false, false)
	if err != nil || !secure || addr != "0.0.0.0:8080" {
		return errors.New("local Docker HTTPS requires a loopback HTTPS origin and the Compose container port")
	}
	u, _ := url.Parse(origin)
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Host != "127.0.0.1:"+strconv.Itoa(port) {
		return errors.New("local Docker HTTPS requires a canonical 127.0.0.1 origin with an explicit port")
	}
	return nil
}

func serve(st *store.Store, addr, web, origin string, secure bool, manager *managed.Manager, tlsCert, tlsKey string) error {
	aiKey := os.Getenv("SCARLET_CLASSIFICATION_AI_KEY")
	if aiKey == "" {
		aiKey = os.Getenv("SCARLET_MANAGED_PG_KEY")
	}
	var ai *classificationai.Manager
	var err error
	if path := os.Getenv("SCARLET_CLASSIFICATION_AI_CA_FILE"); path != "" {
		certificate, readErr := os.Open(path)
		if readErr != nil {
			return errors.New("could not read configured classification AI CA certificate")
		}
		pem, readErr := io.ReadAll(io.LimitReader(certificate, (1<<20)+1))
		_ = certificate.Close()
		if readErr != nil || len(pem) > 1<<20 {
			return errors.New("invalid classification AI CA certificate file")
		}
		roots, rootErr := x509.SystemCertPool()
		if rootErr != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("invalid classification AI CA certificates")
		}
		ai, err = classificationai.NewWithRootCAs(aiKey, os.Getenv("SCARLET_CLASSIFICATION_AI_HOSTS"), roots)
	} else {
		ai, err = classificationai.New(aiKey, os.Getenv("SCARLET_CLASSIFICATION_AI_HOSTS"))
	}
	if err != nil {
		return errors.New("could not configure classification AI; check its encryption key and allowed hosts")
	}
	handler, err := newHandler(httpapi.NewWithClassificationAI(st, origin, secure, manager, ai), web)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	shutdown, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if tlsCert == "" {
		if manager != nil {
			go manager.Run(shutdown)
		}
		go runAssessmentWorker(shutdown, st)
		go runOperationsReportWorker(shutdown, st)
		go runGatewayCacheMaintenance(shutdown, st)
	}
	go func() {
		<-shutdown.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	slog.Info("Scarlet Plume API listening", "addr", addr, "local_https_companion", tlsCert != "")
	if tlsCert != "" {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		err = server.ListenAndServeTLS(tlsCert, tlsKey)
	} else {
		err = server.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func newHandler(api http.Handler, web string) (http.Handler, error) {
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.Handle("/scim/v2/", api)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if web != "" {
		info, err := os.Stat(web + "/index.html")
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("build web/dist before serving the Vue application")
		}
		files := http.FileServer(http.Dir(web))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			files.ServeHTTP(w, r)
		})
	}
	return mux, nil
}
