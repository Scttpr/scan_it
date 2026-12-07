// Command scanit-server is the scanit server: ingest, identity merge, safety
// policy and the query API, in one static binary.
//
//	scanit-server migrate
//	scanit-server serve
//	scanit-server admin create-user --username alice --role admin
//	scanit-server admin create-token --site Plant --zone office
//	scanit-server admin zone-policy --site Plant --zone office --allow 10.10.0.0/24
//	scanit-server seed-demo
//
// Every flag can also be given as an environment variable: --data-dir is
// SCANIT_DATA_DIR, and so on. Secrets are read from files or the
// environment, never from flags.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/api"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/seed"
	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/tasks"
	"scanit.local/scanit/internal/version"
)

const usage = `scanit-server ` + "%s" + `

Usage:
  scanit-server serve          run the collector API and the user API
  scanit-server migrate        apply database migrations
` + adminCommands + `  scanit-server seed-demo      generate a demo site through the ingest path
  scanit-server backfill-changes  write the change-history backfill of sites not yet done
                               (also run by migrate and serve --migrate)
  scanit-server healthcheck    exit 0 when the listeners and the database are healthy
  scanit-server version        print the version and build information

Run a command with -h for its flags. Every flag can also be set through
the environment as SCANIT_<FLAG> (--database-url is SCANIT_DATABASE_URL,
--user-listen is SCANIT_USER_LISTEN); a flag on the command line wins.
The database URL is also read from DATABASE_URL when nothing else sets it.
`

const adminUsage = `Usage:
` + adminCommands + `
Run an admin command with -h for its flags.`

const adminCommands = `  scanit-server admin create-user   create or update a local account
  scanit-server admin set-password  replace the password of a local account
  scanit-server admin set-role      approve a single sign-on account, or change any account's role
  scanit-server admin list-sessions list user sessions
  scanit-server admin revoke-sessions  end sessions (one, a user's, everyone's)
  scanit-server admin create-token  create a one-time collector enrolment token
  scanit-server admin zone-policy   set the active-scan and privacy policy of a zone
  scanit-server admin maintenance-window  list, add or delete maintenance windows for active jobs
  scanit-server admin ca status|rotate|finish  rotate the internal CA (planned or emergency)
  scanit-server admin undo-merge    undo a recorded device merge
  scanit-server admin retention     list the retention periods, or set one
  scanit-server admin purge         delete what one collector contributed, or one device
                                    with its evidence (dry run unless --yes)
  scanit-server admin zone-summary  aggregated zone-to-zone flow summary (prototype, with timing)
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if helpRequested(err) {
			return // -h: the usage was printed
		}
		fmt.Fprintln(os.Stderr, "scanit-server:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, usage, version.Version)
		return errors.New("a command is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "serve":
		return cmdServe(ctx, args[1:])
	case "migrate":
		return cmdMigrate(ctx, args[1:])
	case "seed-demo":
		return cmdSeedDemo(ctx, args[1:])
	case "backfill-changes":
		return cmdBackfillChanges(ctx, args[1:])
	case "admin":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, adminUsage)
			return errors.New("admin needs a subcommand")
		}
		if isHelp(args[1]) {
			return showUsage(adminUsage)
		}
		switch args[1] {
		case "create-user":
			return cmdCreateUser(ctx, args[2:])
		case "create-token":
			return cmdCreateToken(ctx, args[2:])
		case "set-role":
			return cmdSetRole(ctx, args[2:])
		case "set-password":
			return cmdSetPassword(ctx, args[2:])
		case "list-sessions":
			return cmdListSessions(ctx, args[2:])
		case "revoke-sessions":
			return cmdRevokeSessions(ctx, args[2:])
		case "zone-policy":
			return cmdZonePolicy(ctx, args[2:])
		case "undo-merge":
			return cmdUndoMerge(ctx, args[2:])
		case "maintenance-window":
			return cmdMaintenanceWindow(ctx, args[2:])
		case "zone-summary":
			return cmdZoneSummary(ctx, args[2:])
		case "retention":
			return cmdRetention(ctx, args[2:])
		case "purge":
			return cmdPurge(ctx, args[2:])
		case "ca":
			return cmdCA(ctx, args[2:])
		}
		return fmt.Errorf("unknown admin subcommand %q\n%s", args[1], adminUsage)
	case "healthcheck":
		return cmdHealthcheck(ctx, args[1:])
	case "version", "--version":
		printVersion()
		return nil
	case "help", "-h", "-help", "--help":
		fmt.Fprintf(helpOut, usage, version.Version)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// common holds the flags every command takes.
type common struct {
	fs              *flag.FlagSet
	databaseURL     string
	databaseURLFile string
	logLevel        string
	logFormat       string
}

func newFlags(name string) *common {
	c := &common{fs: flag.NewFlagSet("scanit-server "+name, flag.ContinueOnError)}
	c.fs.Usage = func() {
		out := c.fs.Output()
		fmt.Fprintf(out, "Usage: scanit-server %s [flags]\n", name)
		if d := descriptions[name]; d != "" {
			fmt.Fprintf(out, "\n%s\n", d)
		}
		fmt.Fprintf(out, "\nFlags (each also read from SCANIT_<FLAG> when not given, e.g. --database-url from SCANIT_DATABASE_URL):\n")
		c.fs.PrintDefaults()
	}
	c.fs.StringVar(&c.databaseURL, "database-url", "", "PostgreSQL connection URL (prefer --database-url-file or the environment)")
	c.fs.StringVar(&c.databaseURLFile, "database-url-file", "", "file containing the PostgreSQL connection URL")
	c.fs.StringVar(&c.logLevel, "log-level", "info", "debug, info, warn or error")
	c.fs.StringVar(&c.logFormat, "log-format", "text", "text or json")
	return c
}

// parse parses the flags, then fills every flag that was not given from its
// SCANIT_* environment variable.
func (c *common) parse(args []string) error {
	if err := c.fs.Parse(args); err != nil {
		return err
	}
	if c.fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", c.fs.Arg(0))
	}
	set := map[string]bool{}
	c.fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var errs []error
	c.fs.VisitAll(func(f *flag.Flag) {
		if set[f.Name] {
			return
		}
		env := "SCANIT_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := os.LookupEnv(env); ok {
			if err := c.fs.Set(f.Name, v); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", env, err))
			}
		}
	})
	return errors.Join(errs...)
}

func (c *common) logger() *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.logLevel)); err != nil {
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if c.logFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// dbURL resolves the database URL without ever logging it.
func (c *common) dbURL() (string, error) {
	if c.databaseURLFile != "" {
		data, err := os.ReadFile(c.databaseURLFile) //nolint:gosec // operator-chosen file
		if err != nil {
			return "", fmt.Errorf("read database url file: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	if c.databaseURL != "" {
		return c.databaseURL, nil
	}
	if v := os.Getenv("DATABASE_URL"); v != "" {
		return v, nil
	}
	return "", errors.New("no database configured: set SCANIT_DATABASE_URL, --database-url-file or DATABASE_URL")
}

func (c *common) open(ctx context.Context) (*pgxpool.Pool, error) {
	url, err := c.dbURL()
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, url)
}

func cmdMigrate(ctx context.Context, args []string) error {
	c := newFlags("migrate")
	if err := c.parse(args); err != nil {
		return err
	}
	url, err := c.dbURL()
	if err != nil {
		return err
	}
	started := time.Now()
	n, err := store.MigrateLogged(ctx, url, func(version int64, file string, took time.Duration) {
		c.logger().Info("migration applied", "version", version, "file", file, "took", took.Round(time.Millisecond))
	})
	if err != nil {
		return err
	}
	c.logger().Info("migrations applied", "count", n, "took", time.Since(started).Round(time.Millisecond))
	// Monthly partitions exist before the first row arrives.
	pool, err := store.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	// Evidence stored before the privacy switches were applied to it.
	scrubbed, err := tasks.ScrubPayloads(ctx, pool)
	if err != nil {
		return err
	}
	if scrubbed > 0 {
		c.logger().Info("stored observations scrubbed of data the privacy switches do not allow", "rows", scrubbed)
	}
	if err := tasks.EnsurePartitions(ctx, pool, time.Now()); err != nil {
		return err
	}
	_, err = changes.Backfill(ctx, pool, c.logger(), time.Now())
	return err
}

// cmdBackfillChanges writes the change-history backfill (appearance and
// identity events of the last 30 days, cursors) for every site that has
// not had it yet. Idempotent; migrate runs it too.
func cmdBackfillChanges(ctx context.Context, args []string) error {
	c := newFlags("backfill-changes")
	if err := c.parse(args); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	res, err := changes.Backfill(ctx, pool, c.logger(), time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("change history backfilled for %d site(s): %d events\n", res.Sites, res.Events)
	return nil
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func cmdServe(ctx context.Context, args []string) error {
	c := newFlags("serve")
	var (
		dataDir         = c.fs.String("data-dir", "./data", "directory for the internal CA (created 0700, key 0600)")
		collectorListen = c.fs.String("collector-listen", ":8443", "address of the collector API (TLS 1.3, client certificates)")
		userListen      = c.fs.String("user-listen", "127.0.0.1:8080", "address of the user API")
		tlsCert         = c.fs.String("tls-cert", "", "certificate file for the collector API (default: issued by the internal CA)")
		tlsKey          = c.fs.String("tls-key", "", "key file for the collector API")
		tlsHosts        = c.fs.String("tls-hosts", "localhost,127.0.0.1,::1", "names and addresses for the self-issued server certificate")
		userTLSCert     = c.fs.String("user-tls-cert", "", "certificate file for the user API")
		userTLSKey      = c.fs.String("user-tls-key", "", "key file for the user API")
		userTLSInternal = c.fs.Bool("user-tls-internal", false, "serve the user API with a certificate from the internal CA")
		insecureHTTP    = c.fs.Bool("dev-insecure-http", false, "DEVELOPMENT ONLY: allow the user API on plain HTTP on a non-loopback address")
		migrate         = c.fs.Bool("migrate", false, "apply database migrations before serving")
		uiDir           = c.fs.String("ui-dir", "", "directory with the built UI to serve (optional)")
		corsOrigin      = c.fs.String("cors-origin", "", "one origin allowed to call the user API, for UI development (off by default)")
		certTTL         = c.fs.Duration("collector-cert-ttl", 30*24*time.Hour, "lifetime of collector certificates")
		sessionTTL      = c.fs.Duration("session-ttl", 12*time.Hour, "absolute lifetime of a user session")
		sessionIdle     = c.fs.Duration("session-idle", 2*time.Hour, "idle timeout of a user session")
		pollInterval    = c.fs.Duration("poll-interval", 30*time.Second, "poll interval told to collectors")
		trustedProxies  = c.fs.String("trusted-proxies", "", "comma separated CIDRs of reverse proxies whose X-Forwarded-For is believed (default: none)")
		pushRate        = c.fs.Int("push-rate-per-minute", 120, "PushObservations calls allowed per collector and minute")
		newDevices      = c.fs.Int("max-new-devices-per-hour", 20000, "new devices one collector may create per hour (-1: no limit)")
	)
	var ssoCfg ssoFlags
	ssoCfg.register(c.fs)
	if err := c.parse(args); err != nil {
		return err
	}
	ssoClient, err := ssoCfg.client()
	if err != nil {
		return err
	}
	log := c.logger()
	userTLS := *userTLSInternal || *userTLSCert != ""
	if !userTLS && !isLoopback(*userListen) && !*insecureHTTP {
		return fmt.Errorf("refusing to serve the user API on plain HTTP at %s: the session cookie is Secure. "+
			"Listen on a loopback address behind a TLS reverse proxy, or use --user-tls-cert/--user-tls-key or --user-tls-internal", *userListen)
	}
	if *corsOrigin == "*" || strings.ContainsAny(*corsOrigin, ", ") {
		return errors.New("--cors-origin takes exactly one origin, never a wildcard")
	}
	if *uiDir != "" {
		if st, err := os.Stat(*uiDir); err != nil || !st.IsDir() {
			return fmt.Errorf("--ui-dir %s is not a directory", *uiDir)
		}
	}
	url, err := c.dbURL()
	if err != nil {
		return err
	}
	if *migrate {
		n, err := store.Migrate(ctx, url)
		if err != nil {
			return err
		}
		log.Info("migrations applied", "count", n)
	}
	pool, err := store.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	if *migrate {
		// before the listeners open: ingest and the backfill never race
		if _, err := changes.Backfill(ctx, pool, log, time.Now()); err != nil {
			return err
		}
	}
	cas, err := pki.OpenAuthority(*dataDir, true)
	if err != nil {
		return err
	}
	// Collectors pin the server CA at enrolment (--ca-fingerprint); it is the
	// previous CA while a rotation is in progress.
	if set := cas.Current(); set.Previous != nil {
		log.Info("internal CA ready, rotation in progress", "ca_fingerprint_sha256", set.ServerSigner().FingerprintHex(),
			"active_ca_sha256", set.Active.FingerprintHex())
	} else {
		log.Info("internal CA ready", "ca_fingerprint_sha256", set.Active.FingerprintHex())
	}
	// The server certificates, for the expiry warning; filled below, read
	// once the listeners run.
	var serverCerts []func() api.CertValidity
	var proxies []netip.Prefix
	for _, s := range strings.Split(*trustedProxies, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := ident.ParseCIDR(s)
		if err != nil {
			return fmt.Errorf("--trusted-proxies: %w", err)
		}
		proxies = append(proxies, p)
	}

	a := api.New(pool, log, cas, api.Config{
		CollectorCertTTL: *certTTL, PollInterval: *pollInterval, SessionTTL: *sessionTTL, SessionIdle: *sessionIdle,
		CORSOrigin: *corsOrigin, UIDir: *uiDir, HSTS: userTLS,
		TrustedProxies: proxies, PushesPerMinute: *pushRate, NewDevicesPerHour: *newDevices,
		SSO: ssoClient, LocalAdminsOnly: ssoCfg.localAdminsOnly,
		ServerCertificates: func() []api.CertValidity {
			out := make([]api.CertValidity, 0, len(serverCerts))
			for _, c := range serverCerts {
				out = append(out, c())
			}
			return out
		},
	})
	if ssoClient != nil {
		// Discovery is retried at sign-in while the provider is unreachable.
		go func() {
			if err := ssoClient.Discover(ctx); err != nil {
				log.Warn("single sign-on: identity provider not reachable yet", "issuer", ssoCfg.issuer, "error", err)
				return
			}
			log.Info("single sign-on ready", "issuer", ssoCfg.issuer, "role_source", ssoClient.RoleSource(), "local_login_admins_only", ssoCfg.localAdminsOnly)
		}()
	}

	hosts := strings.Split(*tlsHosts, ",")
	// Signed by the server CA of the moment: it moves to the new CA when a
	// rotation is finished, without a restart.
	internalCert := func(name string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
		src, err := pki.NewServerCert(hosts, func() *pki.CA { return cas.Current().ServerSigner() })
		if err != nil {
			return nil, err
		}
		serverCerts = append(serverCerts, func() api.CertValidity { return api.CertValidity{Name: name, NotAfter: src.NotAfter()} })
		return src.GetCertificate, nil
	}
	fileCert := func(name, certFile, keyFile string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS certificate: %w", err)
		}
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
			serverCerts = append(serverCerts, func() api.CertValidity { return api.CertValidity{Name: name + " " + certFile, NotAfter: leaf.NotAfter} })
		}
		return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, nil
	}

	// Collector listener: TLS 1.3 only; a client certificate is requested and
	// verified by the handler against the CA set in force, and required for
	// everything except Enroll.
	collectorTLS := api.CollectorTLSConfig(nil)
	if *tlsCert != "" {
		collectorTLS.GetCertificate, err = fileCert("collector listener certificate", *tlsCert, *tlsKey)
	} else {
		collectorTLS.GetCertificate, err = internalCert("collector listener certificate")
	}
	if err != nil {
		return err
	}
	// Requests run under their own context, cancelled only when the drain
	// deadline has passed: a request still running then (a long push) rolls
	// back instead of keeping the database pool from closing.
	requests, abortRequests := context.WithCancel(context.Background())
	defer abortRequests()
	base := func(net.Listener) context.Context { return requests }
	collectorSrv := &http.Server{
		Addr: *collectorListen, Handler: a.CollectorHandler(), TLSConfig: collectorTLS,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 3 * time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, BaseContext: base,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	userSrv := &http.Server{
		Addr: *userListen, Handler: a.UserHandler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, BaseContext: base,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	if userTLS {
		userSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if *userTLSCert != "" {
			userSrv.TLSConfig.GetCertificate, err = fileCert("user API certificate", *userTLSCert, *userTLSKey)
		} else {
			userSrv.TLSConfig.GetCertificate, err = internalCert("user API certificate")
		}
		if err != nil {
			return err
		}
	} else if !isLoopback(*userListen) {
		log.Warn("user API on plain HTTP on a non-loopback address (--dev-insecure-http): development only", "addr", *userListen)
	}

	var background sync.WaitGroup
	background.Go(func() { tasks.Run(ctx, pool, log) })
	background.Go(func() { a.RunBackground(ctx) })
	background.Go(func() { a.WatchCA(ctx, cas.Reload, 10*time.Second) })

	errc := make(chan error, 2)
	go func() {
		log.Info("collector API listening", "addr", *collectorListen, "tls", "1.3, client certificates")
		errc <- collectorSrv.ListenAndServeTLS("", "")
	}()
	go func() {
		log.Info("user API listening", "addr", *userListen, "tls", userTLS, "ui", *uiDir != "", "version", version.Version)
		if userTLS {
			errc <- userSrv.ListenAndServeTLS("", "")
			return
		}
		errc <- userSrv.ListenAndServe()
	}()
	select {
	case err = <-errc:
	case <-ctx.Done():
		log.Info("shutting down")
	}
	// Graceful stop: no new connections; requests in flight (an ingest batch
	// is one transaction) finish, background tasks stop, within 20 s.
	stopping := time.Now()
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Both listeners stop accepting at once, then drain in parallel.
	var collectorErr, userErr error
	var draining sync.WaitGroup
	draining.Go(func() { collectorErr = collectorSrv.Shutdown(shutdown) })
	draining.Go(func() { userErr = userSrv.Shutdown(shutdown) })
	draining.Wait()
	abortRequests() // past the deadline: what still runs rolls back
	stopped := make(chan struct{})
	go func() { background.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-shutdown.Done():
	}
	if collectorErr != nil || userErr != nil || shutdown.Err() != nil {
		log.Warn("stopped before every request finished", "took", time.Since(stopping).Round(time.Millisecond),
			"collector", collectorErr, "user", userErr)
	} else {
		log.Info("stopped", "took", time.Since(stopping).Round(time.Millisecond))
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// readSecret reads a secret from a file, an environment variable or, as a
// last resort, one line of standard input. It is never a flag: flags show
// up in the process list.
func readSecret(file, env, prompt string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file) //nolint:gosec // operator-chosen file
		if err != nil {
			return "", fmt.Errorf("read %s: %w", file, err)
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	if v := os.Getenv(env); v != "" {
		return v, nil
	}
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read from standard input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdCreateUser(ctx context.Context, args []string) error {
	c := newFlags("admin create-user")
	username := c.fs.String("username", "", "account name")
	email := c.fs.String("email", "", "e-mail address (optional)")
	role := c.fs.String("role", auth.RoleViewer, "viewer, operator or admin")
	passwordFile := c.fs.String("password-file", "", "file containing the password (otherwise SCANIT_PASSWORD or standard input)")
	if err := c.parse(args); err != nil {
		return err
	}
	password, err := readSecret(*passwordFile, "SCANIT_PASSWORD", fmt.Sprintf("Password for %s (min %d characters, input is echoed): ", *username, auth.MinPasswordLength))
	if err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := auth.CreateUser(ctx, pool, *username, *email, *role, password); err != nil {
		return err
	}
	fmt.Printf("user %s saved with role %s\n", auth.Subject(*username), *role)
	return nil
}

// createElsewhere tells how to create a missing site or zone, for commands
// that have no --create.
const createElsewhere = "check the name, or create it under Administration, Sites and zones in the web app"

// siteAndZone resolves names to ids, optionally creating them. hint is
// appended to the error when one does not exist.
func siteAndZone(ctx context.Context, tx pgx.Tx, site, zone string, create bool, hint string) (siteID string, zoneID *string, err error) {
	if site == "" {
		return "", nil, errors.New("--site is required")
	}
	err = tx.QueryRow(ctx, "select id from sites where name = $1", site).Scan(&siteID)
	if errors.Is(err, pgx.ErrNoRows) && create {
		err = tx.QueryRow(ctx, "insert into sites (name) values ($1) returning id", site).Scan(&siteID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, fmt.Errorf("site %q does not exist (%s)", site, hint)
	}
	if err != nil {
		return "", nil, err
	}
	if zone == "" {
		return siteID, nil, nil
	}
	var id string
	err = tx.QueryRow(ctx, "select id from zones where site_id = $1 and name = $2", siteID, zone).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) && create {
		err = tx.QueryRow(ctx, "insert into zones (site_id, name) values ($1, $2) returning id", siteID, zone).Scan(&id)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, fmt.Errorf("zone %q does not exist in site %q (%s)", zone, site, hint)
	}
	if err != nil {
		return "", nil, err
	}
	return siteID, &id, nil
}

func cmdCreateToken(ctx context.Context, args []string) error {
	c := newFlags("admin create-token")
	site := c.fs.String("site", "", "site name")
	zone := c.fs.String("zone", "", "zone name (optional: a collector without a zone can only work passively)")
	ttl := c.fs.Duration("ttl", time.Hour, "validity of the token (at most 24h)")
	create := c.fs.Bool("create", false, "create the site and zone when they do not exist")
	dataDir := c.fs.String("data-dir", "./data", "directory of the internal CA (to print the fingerprint collectors pin)")
	modeList := c.fs.String("modes", "", "required: comma separated modes the collector may enrol with ("+validModes+")")
	if err := c.parse(args); err != nil {
		return err
	}
	if *ttl <= 0 || *ttl > 24*time.Hour {
		return errors.New("--ttl must be between 1s and 24h")
	}
	// The fingerprint collectors pin comes from the server's CA: without it no
	// token is created (a token without the right fingerprint cannot enrol).
	cas, err := pki.OpenAuthority(*dataDir, false)
	if err != nil {
		return err
	}
	ca := cas.Current().ServerSigner() // the previous CA during a rotation
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	modes := []string{}
	for _, m := range strings.Split(*modeList, ",") {
		if m = strings.ToLower(strings.TrimSpace(m)); m == "" {
			continue
		}
		if model.ParseMode(m) == 0 {
			return fmt.Errorf("--modes: unknown collector mode %q (valid: %s)", m, validModes)
		}
		modes = append(modes, m)
	}
	if len(modes) == 0 {
		return fmt.Errorf("--modes is required: state the modes the collector will enrol with (%s)", validModes)
	}
	token, hash, err := api.NewEnrolmentToken()
	if err != nil {
		return err
	}
	expires := time.Now().Add(*ttl)
	err = store.InTx(ctx, pool, func(tx pgx.Tx) error {
		siteID, zoneID, err := siteAndZone(ctx, tx, *site, *zone, *create, "use --create")
		if err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `insert into enrolment_tokens (token_hash, site_id, zone_id, created_by, expires_at, modes)
			values ($1, $2, $3, 'cli', $4, $5) returning id`, hash, siteID, zoneID, expires, modes).Scan(&id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'CreateEnrolmentToken', $1, $2)`,
			id, map[string]any{"site": *site, "zone": *zone, "expires_at": expires, "modes": modes})
		return err
	})
	if err != nil {
		return err
	}
	// The token goes to standard output only; it is shown once.
	fmt.Println(token)
	fmt.Fprintf(os.Stderr, "one-time token valid until %s\n", expires.Format(time.RFC3339))
	fmt.Fprintf(os.Stderr, "CA fingerprint (sha256), for the collector's --ca-fingerprint: %s\n", ca.FingerprintHex())
	return nil
}

func parseCIDRs(list string) ([]string, error) {
	out := []string{}
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := ident.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR", s)
		}
		out = append(out, p.String())
	}
	return out, nil
}

// cmdZonePolicy changes the scan and privacy policy of a zone. It is
// incremental: only the flags given change, everything else keeps its value.
// The same policy can be set through UpsertZone (Zone.policy). Every change
// is audited and the resulting policy is printed.
func cmdZonePolicy(ctx context.Context, args []string) error {
	c := newFlags("admin zone-policy")
	site := c.fs.String("site", "", "site name")
	zone := c.fs.String("zone", "", "zone name")
	allow := c.fs.String("allow", "", "comma separated CIDRs opted in to active scanning (give an empty value to clear)")
	deny := c.fs.String("deny", "", "comma separated CIDRs never to be scanned (give an empty value to clear)")
	maxPPS := c.fs.Uint("max-pps", 0, "maximum packets per second for active jobs (0: collector default)")
	maxTiming := c.fs.Uint("max-nmap-timing", 0, "highest nmap timing template allowed, 0 to 5 (0: default 3)")
	usernames := c.fs.Bool("collect-usernames", false, "privacy switch: keep process account names")
	processArgs := c.fs.Bool("collect-process-args", false, "privacy switch: allow collectors to send process arguments")
	snmpContact := c.fs.Bool("collect-snmp-contact", false, "privacy switch: keep the SNMP contact (sysContact) of devices")
	serviceDetection := c.fs.Bool("allow-service-detection", false, "allow nmap version probing (-sV) in this zone")
	osDetection := c.fs.Bool("allow-os-detection", false, "allow nmap OS fingerprinting (-O) in this zone")
	domains := c.fs.Bool("collect-domains", false, "privacy switch: keep names looked up or visited (DNS, TLS server name)")
	accounts := c.fs.Bool("collect-access-accounts", false, "privacy switch: keep remote-access account names (VPN, gateway and tool logins)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *zone == "" {
		return errors.New("--zone is required")
	}
	given := map[string]bool{} // flags set on the command line or through the environment
	c.fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	allowed, err := parseCIDRs(*allow)
	if err != nil {
		return fmt.Errorf("--allow: %w", err)
	}
	denied, err := parseCIDRs(*deny)
	if err != nil {
		return fmt.Errorf("--deny: %w", err)
	}
	if *maxPPS > 1_000_000 {
		return errors.New("--max-pps is too large")
	}
	if *maxTiming > 5 {
		return errors.New("--max-nmap-timing must be between 0 and 5")
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		siteID, zoneID, err := siteAndZone(ctx, tx, *site, *zone, false, createElsewhere)
		if err != nil {
			return err
		}
		// An ingest batch in flight finishes first, under the old policy, so
		// the scrub below sees what it stored (F-52).
		if err := ingest.LockSite(ctx, tx, siteID); err != nil {
			return err
		}
		// same rule as UpsertZone: the policy subnets lie inside the zone
		var outside []string
		if err := tx.QueryRow(ctx, `select coalesce(array_agg(p::text), '{}') from unnest($2::cidr[] || $3::cidr[]) as p
			where not exists (select 1 from zones z, unnest(z.cidrs) as zc where z.id = $1 and p <<= zc)`,
			*zoneID, allowed, denied).Scan(&outside); err != nil {
			return err
		}
		if len(outside) > 0 {
			return fmt.Errorf("not inside the zone's CIDRs: %s", strings.Join(outside, ", "))
		}
		// Each column changes only when its flag was given.
		var (
			passive                                       bool
			nowAllowed, nowDenied                         []string
			pps, timing                                   int32
			users, procArgs, contact, svcDetect, osDetect bool
			keepDomains, keepAccounts                     bool
		)
		if err := tx.QueryRow(ctx, `update zones set
				allowed_cidrs = case when $2 then $3::cidr[] else allowed_cidrs end,
				denied_cidrs = case when $4 then $5::cidr[] else denied_cidrs end,
				max_packets_per_second = case when $6 then $7 else max_packets_per_second end,
				max_nmap_timing = case when $8 then $9 else max_nmap_timing end,
				collect_usernames = case when $10 then $11 else collect_usernames end,
				collect_process_args = case when $12 then $13 else collect_process_args end,
				collect_snmp_contact = case when $14 then $15 else collect_snmp_contact end,
				allow_service_detection = case when $16 then $17 else allow_service_detection end,
				allow_os_detection = case when $18 then $19 else allow_os_detection end,
				collect_domains = case when $20 then $21 else collect_domains end,
				collect_access_accounts = case when $22 then $23 else collect_access_accounts end
			where id = $1
			returning passive_only, allowed_cidrs::text[], denied_cidrs::text[], max_packets_per_second, max_nmap_timing,
				collect_usernames, collect_process_args, collect_snmp_contact, allow_service_detection, allow_os_detection, collect_domains, collect_access_accounts`,
			*zoneID, given["allow"], allowed, given["deny"], denied, given["max-pps"], int32(*maxPPS), //nolint:gosec // bounded above
			given["max-nmap-timing"], int32(*maxTiming), given["collect-usernames"], *usernames, //nolint:gosec // bounded above
			given["collect-process-args"], *processArgs, given["collect-snmp-contact"], *snmpContact,
			given["allow-service-detection"], *serviceDetection, given["allow-os-detection"], *osDetection, given["collect-domains"], *domains,
			given["collect-access-accounts"], *accounts).
			Scan(&passive, &nowAllowed, &nowDenied, &pps, &timing, &users, &procArgs, &contact, &svcDetect, &osDetect, &keepDomains, &keepAccounts); err != nil {
			return err
		}
		// Switched off: the accounts already stored for the zone go too (F-43).
		var scrubbed int64
		if given["collect-access-accounts"] && !keepAccounts {
			if scrubbed, err = tasks.ScrubAccounts(ctx, tx, *zoneID); err != nil {
				return err
			}
		}
		changed := []string{}
		for name := range given {
			switch name {
			case "site", "zone", "database-url", "database-url-file", "log-level", "log-format":
			default:
				changed = append(changed, name)
			}
		}
		policy := map[string]any{
			"allowed_cidrs": nowAllowed, "denied_cidrs": nowDenied, "max_packets_per_second": pps, "max_nmap_timing": timing,
			"collect_usernames": users, "collect_process_args": procArgs, "collect_snmp_contact": contact,
			"allow_service_detection": svcDetect, "allow_os_detection": osDetect, "collect_domains": keepDomains,
			"collect_access_accounts": keepAccounts,
		}
		if len(changed) > 0 {
			if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'zone-policy', $1, $2)`,
				*zoneID, map[string]any{"changed": changed, "policy": policy, "accounts_scrubbed": scrubbed}); err != nil {
				return err
			}
		}
		fmt.Printf("policy of zone %s (%d setting(s) changed):\n", *zone, len(changed))
		fmt.Printf("  allowed_cidrs            %s\n  denied_cidrs             %s\n  max_packets_per_second   %d\n  max_nmap_timing          %d\n",
			strings.Join(nowAllowed, ","), strings.Join(nowDenied, ","), pps, timing)
		fmt.Printf("  collect_usernames        %v\n  collect_process_args     %v\n  collect_snmp_contact     %v\n  allow_service_detection  %v\n  allow_os_detection       %v\n",
			users, procArgs, contact, svcDetect, osDetect)
		fmt.Printf("  collect_domains          %v\n", keepDomains)
		fmt.Printf("  collect_access_accounts  %v\n", keepAccounts)
		if scrubbed > 0 {
			fmt.Printf("note: %d stored record(s) of the zone were cleared of remote-access accounts\n", scrubbed)
		}
		if passive {
			fmt.Println("note: the zone is passive only; no active job will be accepted whatever is allowed here")
		}
		return nil
	})
}

// cmdHealthcheck exits 0 when the server answers on both listeners and can
// reach its database. It takes the same listen flags (or SCANIT_*
// variables) as serve, so a container can run it without a shell.
func cmdHealthcheck(ctx context.Context, args []string) error {
	c := newFlags("healthcheck")
	collectorListen := c.fs.String("collector-listen", ":8443", "address of the collector API")
	userListen := c.fs.String("user-listen", "127.0.0.1:8080", "address of the user API")
	userTLS := c.fs.Bool("user-tls", false, "the user API speaks TLS (set when serve runs with --user-tls-internal or --user-tls-cert)")
	if err := c.parse(args); err != nil {
		return err
	}
	local := func(addr string) (string, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return "", fmt.Errorf("listen address %q: %w", addr, err)
		}
		if ip, err := netip.ParseAddr(host); host == "" || (err == nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, port), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Collector listener: a TCP connection is enough to know it accepts.
	addr, err := local(*collectorListen)
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("collector API: %w", err)
	}
	_ = conn.Close()
	// User listener: /healthz also checks the database.
	addr, err = local(*userListen)
	if err != nil {
		return err
	}
	scheme := "http"
	client := &http.Client{}
	internalTLS, _ := strconv.ParseBool(strings.TrimSpace(os.Getenv("SCANIT_USER_TLS_INTERNAL"))) // 1, t, true, TRUE...
	if *userTLS || internalTLS || os.Getenv("SCANIT_USER_TLS_CERT") != "" {
		scheme = "https"
		// The probe talks to this very host over loopback and only reads a
		// status code; the certificate may be for the public name.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // local liveness probe, see above
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("user API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("user API: unhealthy (%s)", resp.Status)
	}
	fmt.Println("ok")
	return nil
}

func cmdSeedDemo(ctx context.Context, args []string) error {
	c := newFlags("seed-demo")
	name := c.fs.String("site-name", "Demo Plant", "name of the demo site")
	seedValue := c.fs.Uint64("seed", 1, "seed of the generator: the same seed gives the same site")
	days := c.fs.Int("days", 4, "days of flow history (1 to 6)")
	reset := c.fs.Bool("reset", false, "replace an existing site of the same name")
	scale := c.fs.Int("scale", 1, "add scale-1 extra office buildings of about 200 devices each (245 gives about 50,000 devices)")
	live := c.fs.Bool("with-live-collector", false, "leave one usable (not revoked) collector bound to the office zone, to demonstrate job creation")
	liveState := c.fs.String("live-collector-state", "", "write a real key, certificate and state file for the live collector into this directory "+
		"(implies --with-live-collector; run the collector with --state-dir pointing at it)")
	liveServer := c.fs.String("live-collector-server", "https://127.0.0.1:8443", "collector API URL recorded in the live collector's state")
	dataDir := c.fs.String("data-dir", "./data", "the server's data directory, whose internal CA signs the live collector's certificate")
	if err := c.parse(args); err != nil {
		return err
	}
	var ca *pki.CA
	if *liveState != "" {
		*live = true
		var err error
		if ca, err = pki.LoadCA(*dataDir); err != nil {
			return err
		}
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	started := time.Now()
	sum, err := seed.Run(ctx, pool, c.logger(), seed.Options{
		SiteName: *name, Seed: *seedValue, Days: *days, Reset: *reset, Scale: *scale, LiveCollector: *live,
		LiveState: *liveState, LiveServer: *liveServer, CA: ca,
	})
	if err != nil {
		return err
	}
	fmt.Printf("demo site %q (%s): %d devices, %d physical links, %d conversations, %d external endpoints, %d flow buckets from %d observations in %s\n",
		*name, sum.SiteID, sum.Devices, sum.Links, sum.Conversations, sum.Externals, sum.Buckets, sum.Observations, time.Since(started).Round(time.Millisecond))
	fmt.Printf("review queues: %d merge candidates, %d quarantined sightings\n", sum.MergeCandidates, sum.Quarantined)
	if *liveState != "" {
		fmt.Printf("live collector %q: state written to %s (server %s)\n", seed.LiveCollectorName, *liveState, *liveServer)
	}
	if sum.Rejected > 0 {
		return fmt.Errorf("%d demo observations were rejected", sum.Rejected)
	}
	return nil
}

// cmdUndoMerge reverses a recorded merge (see ingest.UndoMerge for what can
// and cannot be restored). There is no RPC for it yet.
func cmdUndoMerge(ctx context.Context, args []string) error {
	c := newFlags("admin undo-merge")
	decision := c.fs.Int64("decision", 0, "id of the merge decision (merge_decisions.id) to undo")
	reason := c.fs.String("reason", "", "why (recorded)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *decision <= 0 {
		return errors.New("--decision is required")
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		var site string
		err := tx.QueryRow(ctx, `select d.site_id from merge_decisions m join devices d on d.id = m.device_a where m.id = $1`, *decision).Scan(&site)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("merge decision %d does not exist", *decision)
		}
		if err != nil {
			return err
		}
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		keep, gone, err := ingest.UndoMerge(ctx, tx, *decision, "cli", *reason)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'undo-merge', $1, $2)`,
			keep, map[string]any{"decision": *decision, "revived": gone, "reason": *reason}); err != nil {
			return err
		}
		fmt.Printf("merge %d undone: device %s is back, split from %s\n", *decision, gone, keep)
		return nil
	})
}

// cmdZoneSummary runs the prototype of the aggregated graph and prints its
// cost, to size the endpoint before it enters the contract.
func cmdZoneSummary(ctx context.Context, args []string) error {
	c := newFlags("admin zone-summary")
	site := c.fs.String("site", "Demo Plant", "site name")
	hours := c.fs.Int("hours", 24, "window ending now, in hours")
	explain := c.fs.Bool("explain", false, "print the query plan (EXPLAIN ANALYZE) instead of the rows")
	limit := c.fs.Int("limit", 500, "maximum number of rows")
	if err := c.parse(args); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	var siteID string
	if err := pool.QueryRow(ctx, "select id from sites where name = $1", *site).Scan(&siteID); err != nil {
		return fmt.Errorf("site %q: %w", *site, err)
	}
	now := time.Now()
	started := time.Now()
	rows, plan, err := api.ZoneFlowSummary(ctx, pool, siteID, now.Add(-time.Duration(*hours)*time.Hour), now, *limit, *explain)
	if err != nil {
		return err
	}
	for _, line := range plan {
		fmt.Println(line)
	}
	zoneNames := map[string]string{"": "(no zone)"}
	zrows, err := pool.Query(ctx, "select id::text, name from zones where site_id = $1", siteID)
	if err != nil {
		return err
	}
	var zid, zname string
	if _, err := pgx.ForEachRow(zrows, []any{&zid, &zname}, func() error { zoneNames[zid] = zname; return nil }); err != nil {
		return err
	}
	var convs int64
	for _, r := range rows {
		dst := zoneNames[r.DstZoneID]
		if r.DstZoneID == "" {
			dst = fmt.Sprintf("%s (AS%d, %s)", r.DstOrg, r.DstASN, r.DstCountry)
		}
		class := r.FlowClass
		if r.Inbound {
			class += "<-"
		}
		convs += r.Conversations
		fmt.Printf("%-16s -> %-48s %-13s %7d conv %6d src %6d dst %14d bytes  %s\n", zoneNames[r.SrcZoneID], dst, class,
			r.Conversations, r.SrcDevices, r.DstEndpoints, r.BytesOut+r.BytesIn, strings.Join(r.TopProtocols, ","))
	}
	fmt.Printf("%d summary rows covering %d conversations in %s\n", len(rows), convs, time.Since(started).Round(time.Millisecond))
	return nil
}
