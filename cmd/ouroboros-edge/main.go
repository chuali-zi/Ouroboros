// Command ouroboros-edge runs the Ouroboros v7.2.0 pure-Go Fail-Open L1-L4
// Shadow-Diversion and Virtual-Patching Reverse Proxy.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const version = edge.Version

const usage = `ouroboros-edge — Ouroboros v7.2.0 Pure-Go Fail-Open L1-L4 Shadow-Diversion Reverse Proxy
  ouroboros-edge serve -origin <url> -decoy <url[,url...]> [-listen 127.0.0.1:8000] [-tls-listen ""] [-tls-cert ""] [-tls-key ""] [-plan <file|dir>] [-policy-url <url> -policy-key-file <file>] [-policy-poll 30s] [-console <url> -key-file <file>] [-mode enforce|alert-only] [-tarpit-min 0s] [-tarpit-max 0s] [-auto-divert-burst 0] [-auto-divert-window 10s] [-auto-divert-ttl 60s] [-admin off]
  ouroboros-edge check -plan <defense-plan.json|dir> [-allowlist <cidrs>]
  ouroboros-edge version
Use a subcommand with -h for detailed flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	cmd := args[0]
	switch cmd {
	case "version":
		if len(args) > 1 {
			if args[1] == "-h" || args[1] == "--help" {
				fmt.Fprint(stdout, usage)
				return 0
			}
			fmt.Fprintln(stderr, "ouroboros-edge version: unexpected positional arguments")
			return 2
		}
		fmt.Fprintln(stdout, "ouroboros-edge", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ouroboros-edge: unknown command %q\n", cmd)
		return 2
	}
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	planPath := fs.String("plan", "", "path to defense-plan.json or ouroboros-bridge output directory")
	allowlistCSV := fs.String("allowlist", "", "optional comma-separated CIDR/IP allowlist to validate")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(*planPath) == "" {
		fmt.Fprintln(stderr, "ouroboros-edge check: -plan is required")
		return 2
	}

	pol, err := edge.LoadPolicyFile(*planPath)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge check: %v\n", err)
		return 1
	}

	extraAllow, err := edge.ParseAllowlist(splitCSV(*allowlistCSV))
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge check: allowlist: %v\n", err)
		return 1
	}

	pfxDisplay := pol.TokenPrefix
	if pfxDisplay == "" {
		pfxDisplay = "(auto)"
	}
	fmt.Fprintf(stdout, "ouroboros-edge %s · plan=%s (%s) · virtual_patches=%d · shadow_diverts=%d · quarantined_skipped=%d · allowlist=%d · token_prefix=%s\n",
		version,
		firstNonEmpty(pol.RunID, "unnamed"),
		pol.SchemaVersion,
		len(pol.VirtualPatches),
		len(pol.ShadowDiverts),
		pol.QuarantinedSkipped,
		len(pol.Allowlist)+len(extraAllow),
		pfxDisplay,
	)
	return 0
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listen := fs.String("listen", "127.0.0.1:8000", "public edge HTTP listen address (e.g. 127.0.0.1:8000, :8000)")
	tlsListen := fs.String("tls-listen", "", "optional native HTTPS edge listen address (e.g. 0.0.0.0:8443, empty=off)")
	tlsCertFile := fs.String("tls-cert", "", "optional PEM certificate file for -tls-listen (must be paired with -tls-key)")
	tlsKeyFile := fs.String("tls-key", "", "optional owner-only (0600) PEM private key file for -tls-listen (must be paired with -tls-cert)")
	originURL := fs.String("origin", "", "production application origin URL (http:// or https://)")
	decoyURL := fs.String("decoy", "", "comma-separated Ouroboros decoy upstream URL(s) (1..16 http:// or https://)")
	planPath := fs.String("plan", "", "optional path to defense-plan.json or bridge output directory")
	policyURL := fs.String("policy-url", "", "optional remote signed policy bundle URL (http:// or https://, paired with -policy-key-file)")
	policyKeyFile := fs.String("policy-key-file", "", "path to owner-only (0600) HMAC key file for -policy-url (required when -policy-url is set)")
	policyPoll := fs.Duration("policy-poll", edge.DefaultBundlePollInterval, "polling interval for remote signed policy bundle updates (1s..24h)")
	consoleURL := fs.String("console", "", "optional Ouroboros Console loopback URL (e.g. http://127.0.0.1:8081)")
	keyFile := fs.String("key-file", "", "path to owner-only (0600) Console bearer key file (required when -console is set)")
	tokenPrefix := fs.String("token-prefix", "", "optional HoneyToken prefix override (2..8 lowercase alnum)")
	allowlistCSV := fs.String("allowlist", "127.0.0.1/32", "comma-separated CIDR/IP allowlist bypassing enforcement (empty to disable)")
	mode := fs.String("mode", edge.ModeEnforce, "enforcement mode: enforce or alert-only")
	vpStatus := fs.Int("vp-status", http.StatusForbidden, "HTTP status code for virtual-patch blocks (403 or 400)")
	maxDivertIPs := fs.Int("max-divert-ips", edge.DefaultMaxDivertIPs, "max unique diverted IPs per 300s sliding window before Fail-Open breaker trips (1..10000)")
	verdictTimeout := fs.Duration("verdict-timeout", edge.DefaultVerdictTimeout, "hard Fail-Open timeout for Console verdict/token RPCs (1ms..5s)")
	tarpitMin := fs.Duration("tarpit-min", 0, "minimum adaptive tarpit delay for shadow-diverted traffic (0..5s, 0 disables)")
	tarpitMax := fs.Duration("tarpit-max", 0, "maximum adaptive tarpit delay for shadow-diverted traffic (0..5s, >= -tarpit-min)")
	autoDivertBurst := fs.Int("auto-divert-burst", edge.DefaultAutoDivertBurst, "per-IP sliding-window request burst threshold for automatic shadow-diversion (0..10000, 0 disables)")
	autoDivertWindow := fs.Duration("auto-divert-window", edge.DefaultAutoDivertWindow, "sliding window duration for per-IP burst auto-diversion (1s..5m)")
	autoDivertTTL := fs.Duration("auto-divert-ttl", edge.DefaultAutoDivertTTL, "latch duration for auto-diverted IPs after burst trigger (1s..1h)")
	trustProxy := fs.Bool("trust-proxy", false, "trust incoming X-Forwarded-For / X-Real-IP headers")
	adminAddr := fs.String("admin", "off", "loopback-only admin stats address (e.g. 127.0.0.1:8001) or off")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "ouroboros-edge serve: unexpected positional arguments")
		return 2
	}

	if strings.TrimSpace(*originURL) == "" || strings.TrimSpace(*decoyURL) == "" {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -origin and -decoy are required")
		return 2
	}
	decoyURLs, err := edge.ParseDecoyURLs(*decoyURL)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -decoy: %v\n", err)
		return 2
	}
	if err := edge.ValidateMode(*mode); err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: %v\n", err)
		return 2
	}
	if *vpStatus != http.StatusForbidden && *vpStatus != http.StatusBadRequest {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -vp-status must be 403 or 400")
		return 2
	}
	if *maxDivertIPs < 1 || *maxDivertIPs > 10000 {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -max-divert-ips must be between 1 and 10000")
		return 2
	}
	if *verdictTimeout < time.Millisecond || *verdictTimeout > 5*time.Second {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -verdict-timeout must be between 1ms and 5s")
		return 2
	}
	if *tarpitMin < 0 || *tarpitMin > edge.MaxTarpitDuration {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -tarpit-min must be between 0 and %s\n", edge.MaxTarpitDuration)
		return 2
	}
	if *tarpitMax < 0 || *tarpitMax > edge.MaxTarpitDuration {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -tarpit-max must be between 0 and %s\n", edge.MaxTarpitDuration)
		return 2
	}
	tarpitMaxSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "tarpit-max" {
			tarpitMaxSet = true
		}
	})
	effTarpitMax := *tarpitMax
	if *tarpitMin > 0 && !tarpitMaxSet {
		effTarpitMax = *tarpitMin
	}
	if *tarpitMin > effTarpitMax {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -tarpit-min must not exceed -tarpit-max")
		return 2
	}
	if *autoDivertBurst < 0 || *autoDivertBurst > edge.MaxAutoDivertBurst {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -auto-divert-burst must be between 0 and %d\n", edge.MaxAutoDivertBurst)
		return 2
	}
	if *autoDivertWindow < edge.MinAutoDivertWindow || *autoDivertWindow > edge.MaxAutoDivertWindow {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -auto-divert-window must be between %s and %s\n", edge.MinAutoDivertWindow, edge.MaxAutoDivertWindow)
		return 2
	}
	if *autoDivertTTL < edge.MinAutoDivertTTL || *autoDivertTTL > edge.MaxAutoDivertTTL {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -auto-divert-ttl must be between %s and %s\n", edge.MinAutoDivertTTL, edge.MaxAutoDivertTTL)
		return 2
	}
	trimmedPolicyURL := strings.TrimSpace(*policyURL)
	trimmedPolicyKeyFile := strings.TrimSpace(*policyKeyFile)
	if (trimmedPolicyURL != "") != (trimmedPolicyKeyFile != "") {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -policy-url and -policy-key-file must be provided together")
		return 2
	}
	if *policyPoll < edge.MinBundlePollInterval || *policyPoll > edge.MaxBundlePollInterval {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -policy-poll must be between %s and %s\n", edge.MinBundlePollInterval, edge.MaxBundlePollInterval)
		return 2
	}
	if trimmedPolicyURL != "" {
		if _, err := edge.ValidateBundleURL(trimmedPolicyURL); err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -policy-url: %v\n", err)
			return 2
		}
	}
	if strings.TrimSpace(*consoleURL) != "" && strings.TrimSpace(*keyFile) == "" {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -key-file is required when -console is set")
		return 2
	}
	if strings.TrimSpace(*consoleURL) == "" && strings.TrimSpace(*keyFile) != "" {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -key-file requires -console")
		return 2
	}
	trimmedTLSListen := strings.TrimSpace(*tlsListen)
	trimmedTLSCert := strings.TrimSpace(*tlsCertFile)
	trimmedTLSKey := strings.TrimSpace(*tlsKeyFile)
	if (trimmedTLSCert != "") != (trimmedTLSKey != "") {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -tls-cert and -tls-key must be provided together")
		return 2
	}
	if trimmedTLSListen == "" && (trimmedTLSCert != "" || trimmedTLSKey != "") {
		fmt.Fprintln(stderr, "ouroboros-edge serve: -tls-cert and -tls-key require -tls-listen")
		return 2
	}

	allowlist, err := edge.ParseAllowlist(splitCSV(*allowlistCSV))
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -allowlist: %v\n", err)
		return 2
	}

	var tlsCfg *tls.Config
	if trimmedTLSListen != "" {
		var cert tls.Certificate
		if trimmedTLSCert != "" {
			cert, err = tlsfp.LoadCertFiles(trimmedTLSCert, trimmedTLSKey)
			if err != nil {
				fmt.Fprintf(stderr, "ouroboros-edge serve: load TLS cert/key: %v\n", err)
				return 1
			}
		} else {
			cert, err = tlsfp.GenerateEphemeralCert("localhost", nil)
			if err != nil {
				fmt.Fprintf(stderr, "ouroboros-edge serve: generate ephemeral TLS cert: %v\n", err)
				return 1
			}
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		}
	}

	trimmedPlan := strings.TrimSpace(*planPath)
	var pol *edge.Policy
	if trimmedPlan != "" {
		pol, err = edge.LoadPolicyFile(trimmedPlan)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: %v\n", err)
			return 1
		}
	}

	var policyKey []byte
	if trimmedPolicyURL != "" {
		policyKey, err = bundle.LoadKeyFile(trimmedPolicyKeyFile)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -policy-key-file: %v\n", err)
			return 1
		}
	}

	var consoleClient *edge.ConsoleClient
	stopSSE := func() {}
	if strings.TrimSpace(*consoleURL) != "" {
		key, err := readKeyFile(*keyFile)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -key-file: %v\n", err)
			return 1
		}
		consoleClient, err = edge.NewConsoleClient(*consoleURL, key, *verdictTimeout, nil)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -console: %v\n", err)
			return 1
		}
		defer consoleClient.CloseIdleConnections()
	}

	breaker := edge.NewBreaker(*maxDivertIPs, edge.DefaultBreakerWindow, nil)
	proxy, err := edge.NewProxy(edge.ProxyConfig{
		OriginURL:          *originURL,
		DecoyURLs:          decoyURLs,
		Policy:             pol,
		PolicyPath:         trimmedPlan,
		Console:            consoleClient,
		Breaker:            breaker,
		Mode:               *mode,
		VirtualPatchStatus: *vpStatus,
		TokenPrefix:        *tokenPrefix,
		Allowlist:          allowlist,
		TrustProxy:         *trustProxy,
		TarpitMin:          *tarpitMin,
		TarpitMax:          effTarpitMax,
		AutoDivertBurst:    *autoDivertBurst,
		AutoDivertWindow:   *autoDivertWindow,
		AutoDivertTTL:      *autoDivertTTL,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: %v\n", err)
		return 1
	}

	var bgStderrMu sync.Mutex
	logStderr := func(format string, a ...any) {
		bgStderrMu.Lock()
		defer bgStderrMu.Unlock()
		fmt.Fprintf(stderr, format, a...)
	}

	var puller *edge.BundlePuller
	if trimmedPolicyURL != "" {
		puller, err = edge.NewBundlePuller(edge.BundlePullerConfig{
			URL:          trimmedPolicyURL,
			Key:          policyKey,
			Proxy:        proxy,
			PollInterval: *policyPoll,
			OnEvent: func(event string, pullErr error) {
				switch event {
				case "applied":
					st := proxy.Stats()
					activePol := proxy.Policy()
					vp, sd := 0, 0
					if activePol != nil {
						vp = len(activePol.VirtualPatches)
						sd = len(activePol.ShadowDiverts)
					}
					logStderr("ouroboros-edge bundle: status=applied rev=%d reloads=%d virtual_patches=%d shadow_diverts=%d\n",
						st.BundleRevision, st.PolicyReloads, vp, sd)
				case "rejected":
					st := proxy.Stats()
					msg := ""
					if pullErr != nil {
						msg = pullErr.Error()
					}
					logStderr("ouroboros-edge bundle: status=rejected rev=%d rejections=%d err=%q\n",
						st.BundleRevision, st.BundleRejections, msg)
				case "error":
					st := proxy.Stats()
					msg := ""
					if pullErr != nil {
						msg = pullErr.Error()
					}
					logStderr("ouroboros-edge bundle: status=error rev=%d errors=%d err=%q\n",
						st.BundleRevision, st.PolicyReloadErrors, msg)
				}
			},
		})
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -policy-url: %v\n", err)
			return 1
		}
	}

	publicLn, err := server.Listen(*listen)
	if err != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: -listen: %v\n", err)
		return 1
	}
	defer publicLn.Close()

	endpoints := []server.Endpoint{{
		Listener:        publicLn,
		Handler:         proxy,
		Connections:     256,
		StrictAuthority: false,
		WriteTimeout:    30 * time.Second,
	}}

	var tlsLn net.Listener
	if trimmedTLSListen != "" {
		tlsLn, err = server.Listen(trimmedTLSListen)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -tls-listen: %v\n", err)
			return 1
		}
		defer tlsLn.Close()
		cfgCopy := tlsCfg
		endpoints = append(endpoints, server.Endpoint{
			Listener:        tlsLn,
			Handler:         proxy,
			Connections:     256,
			StrictAuthority: false,
			WriteTimeout:    30 * time.Second,
			ConnContext:     tlsfp.ConnContext,
			WrapListener: func(inner net.Listener) net.Listener {
				return tlsfp.WrapListener(inner, cfgCopy)
			},
		})
	}

	adminDisplay := "off"
	if trimmedAdmin := strings.TrimSpace(*adminAddr); trimmedAdmin != "" && trimmedAdmin != "off" {
		adminLn, err := server.Local(trimmedAdmin)
		if err != nil {
			fmt.Fprintf(stderr, "ouroboros-edge serve: -admin: %v\n", err)
			return 1
		}
		defer adminLn.Close()
		endpoints = append(endpoints, server.Endpoint{
			Listener:        adminLn,
			Handler:         edge.NewAdminHandler(proxy),
			Connections:     8,
			StrictAuthority: true,
		})
		adminDisplay = "http://" + adminLn.Addr().String() + "/edge/stats"
	}

	if consoleClient != nil {
		stopSSE = consoleClient.StartSSE(ctx)
		defer stopSSE()
	}

	stopReload := func() {}
	if trimmedPlan != "" {
		stopReload = startSIGHUPReloader(ctx, proxy, trimmedPlan, logStderr)
		defer stopReload()
	}

	stopPuller := func() {}
	if puller != nil {
		stopPuller = puller.Start(ctx)
		defer stopPuller()
	}

	fmt.Fprintf(stdout, "ouroboros-edge %s · mode=%s · vp_status=%d · max_divert_ips=%d\n",
		version, *mode, *vpStatus, *maxDivertIPs)
	fmt.Fprintln(stdout, "Listen:", "http://"+publicLn.Addr().String()+"/")
	if tlsLn != nil {
		tlsMode := "ephemeral self-signed"
		if trimmedTLSCert != "" {
			tlsMode = "PEM cert"
		}
		fmt.Fprintf(stdout, "TLS Listen: https://%s/ (%s)\n", tlsLn.Addr().String(), tlsMode)
	}
	fmt.Fprintln(stdout, "Origin:", strings.TrimSpace(*originURL))
	if len(decoyURLs) == 1 {
		fmt.Fprintln(stdout, "Decoy:", decoyURLs[0].String())
	} else {
		fmt.Fprintf(stdout, "Decoy: %s (%d nodes)\n", formatDecoyPool(decoyURLs), len(decoyURLs))
	}
	if effTarpitMax > 0 {
		fmt.Fprintf(stdout, "Tarpit: %s..%s (shadow-diverted only)\n", *tarpitMin, effTarpitMax)
	}
	if *autoDivertBurst > 0 {
		fmt.Fprintf(stdout, "Auto-Divert Burst: threshold=%d window=%s ttl=%s (max_ips=%d)\n",
			*autoDivertBurst, *autoDivertWindow, *autoDivertTTL, edge.MaxBurstTrackedIPs)
	}
	if pol != nil {
		fmt.Fprintf(stdout, "Policy: %s (virtual_patches=%d shadow_diverts=%d)\n",
			firstNonEmpty(pol.RunID, pol.SchemaVersion), len(pol.VirtualPatches), len(pol.ShadowDiverts))
	}
	if puller != nil {
		fmt.Fprintf(stdout, "Policy Bundle: %s (poll=%s)\n", trimmedPolicyURL, *policyPoll)
	}
	if consoleClient != nil {
		fmt.Fprintf(stdout, "Console: %s (timeout=%s, SSE active)\n", strings.TrimSpace(*consoleURL), *verdictTimeout)
	}
	fmt.Fprintln(stdout, "Admin (loopback-only):", adminDisplay)
	if trimmedPlan != "" {
		fmt.Fprintln(stdout, "Fail-Open edge proxy ready. SIGHUP to reload policy, SIGINT or SIGTERM to stop.")
	} else {
		fmt.Fprintln(stdout, "Fail-Open edge proxy ready. SIGINT or SIGTERM to stop.")
	}

	runErr := server.Run(ctx, nil, endpoints...)
	stopPuller()
	stopReload()
	stopSSE()
	if runErr != nil {
		fmt.Fprintf(stderr, "ouroboros-edge serve: %v\n", runErr)
		return 1
	}
	return 0
}

func startSIGHUPReloader(parent context.Context, proxy *edge.Proxy, planPath string, logf func(string, ...any)) func() {
	reloadCtx, cancel := context.WithCancel(parent)
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for {
			select {
			case <-reloadCtx.Done():
				return
			case <-hupCh:
				if err := proxy.ReloadPolicyFile(planPath); err != nil {
					st := proxy.Stats()
					logf("ouroboros-edge reload: status=error path=%q errors=%d err=%q\n",
						planPath, st.PolicyReloadErrors, err.Error())
					continue
				}
				pol := proxy.Policy()
				st := proxy.Stats()
				vp, sd := 0, 0
				if pol != nil {
					vp = len(pol.VirtualPatches)
					sd = len(pol.ShadowDiverts)
				}
				logf("ouroboros-edge reload: status=ok path=%q reloads=%d virtual_patches=%d shadow_diverts=%d\n",
					planPath, st.PolicyReloads, vp, sd)
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(hupCh)
			cancel()
			<-done
		})
	}
}

func readKeyFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 132 {
		return "", errors.New("expected a regular file within size limit")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("key file must have owner-only permissions (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > 132 {
		return "", errors.New("key file changed while opening")
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0077 != 0 {
		return "", errors.New("key file must have owner-only permissions (0600)")
	}

	b, err := io.ReadAll(io.LimitReader(f, 133))
	if err != nil {
		return "", err
	}
	if len(b) > 132 {
		return "", errors.New("key file exceeds size limit")
	}
	k := strings.TrimSpace(string(b))
	if len(k) < 32 || len(k) > 128 || strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return "", errors.New("expected 32..128 URL-safe key characters")
	}
	return k, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Split(raw, ",")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func formatDecoyPool(urls []*url.URL) string {
	parts := make([]string, len(urls))
	for i, u := range urls {
		parts[i] = u.String()
	}
	return strings.Join(parts, ",")
}
