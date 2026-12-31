// Command ouroboros runs the Ouroboros v6.4.0 active-defense decoy server,
// its isolated loopback-only observer console (with cluster control plane),
// optional native TLS/JA4 listener, optional HMAC verdict federation & signed
// policy bundle distribution, pre-deployment doctor auditor, and offline
// campaign forensics analyzer.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/amqpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/canary"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/doctor"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/federation"
	"github.com/chuali-zi/Ouroboros/internal/forensics"
	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/ldapdecoy"
	"github.com/chuali-zi/Ouroboros/internal/memcacheddecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mysqldecoy"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/redisdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/smtpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/sshdecoy"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const version = "v6.4.0"

const usage = `Ouroboros / 衔尾蛇 — 面向自主进攻型 AI Agent 的主动防御循环蜜罐
  ouroboros serve [-listen 127.0.0.1:8080] [-tls-listen ""] [-tls-cert ""] [-tls-key ""] [-console 127.0.0.1:8081] [-ssh-listen ""] [-redis-listen ""] [-pg-listen ""] [-mysql-listen ""] [-ldap-listen ""] [-memcached-listen ""] [-dns-listen ""] [-smtp-listen ""] [-amqp-listen ""] [-grpc-listen ""] [-mqtt-listen ""] [-fed-listen ""] [-fed-peers ""] [-fed-key-file ""] [-node-id ""] [-bundle-file ""] [-bundle-key-file ""] [-log-max-bytes 0] [-log-max-backups 3] [-canary-key-file ""]
  ouroboros check [-scenario config/default.json]
  ouroboros doctor [-scenario <file>] [-key-file <file>] [-fed-key-file <file>] [-tls-cert <file> -tls-key <file>] [-plan <file|dir>] [-dir <bundle-dir>] [-bundle-file <file> -bundle-key-file <file>] [-live-console <url>] [-json]
  ouroboros forensics -in <jsonl|-> [-format markdown|json|sigma|iocs-csv|timeline|timeline-json] [-out <file|->]
  ouroboros demo [-out observation.html]
  ouroboros version
Use a subcommand with -h for flags. The observer console is always loopback-only.
`

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func exitCodeOf(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) && ee.code != 0 {
		return ee.code
	}
	return 1
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runWithInput(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "ouroboros:", err)
		os.Exit(exitCodeOf(err))
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	return runWithInput(ctx, args, strings.NewReader(""), out)
}

func runWithInput(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, usage)
		return nil
	}
	cmd := args[0]
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(out)

	switch cmd {
	case "version":
		fmt.Fprintln(out, "Ouroboros", version, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
		return nil
	case "demo":
		dest := flags.String("out", "observation.html", "write an offline 16-step ARTEX replay to a new file (- for stdout)")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		b, err := console.Document("", version)
		if err != nil {
			return err
		}
		if *dest == "-" {
			_, err = out.Write(b)
			return err
		}
		f, err := os.OpenFile(*dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		if _, err = f.Write(b); err != nil {
			_ = f.Close()
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		fmt.Fprintln(out, "Replay:", *dest)
		return nil
	case "doctor":
		return runDoctor(ctx, flags, args[1:], out)
	case "forensics":
		return runForensics(flags, args[1:], in, out)
	case "serve", "check":
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}

	scenario := flags.String("scenario", "", "path to a custom scenario JSON (default: built-in config/default.json, max 32 KiB)")
	l := engine.Defaults()
	flags.IntVar(&l.Campaigns, "campaigns", l.Campaigns, "maximum live active campaigns (1..4096)")
	flags.IntVar(&l.MaxDepth, "max-depth", l.MaxDepth, "causal depth before cyclic rollover (4..1024)")
	flags.IntVar(&l.Events, "events", l.Events, "in-memory event ring capacity (64..16384)")
	flags.IntVar(&l.IdleSeconds, "idle", l.IdleSeconds, "campaign idle expiration in seconds (1..86400)")
	flags.IntVar(&l.LifetimeSeconds, "lifetime", l.LifetimeSeconds, "campaign hard lifetime in seconds (idle..86400)")
	flags.DurationVar(&l.DelayMin, "delay-min", l.DelayMin, "minimum tarpit jitter duration (0..10s)")
	flags.DurationVar(&l.DelayMax, "delay-max", l.DelayMax, "maximum tarpit jitter duration (delay-min..15s)")
	flags.BoolVar(&l.TrustProxy, "trust-proxy", l.TrustProxy, "trust X-Forwarded-For / X-Real-IP headers")
	flags.DurationVar(&l.EpochInterval, "epoch-interval", l.EpochInterval, "moving-target epoch rotation interval (0=off, or 1m..24h)")
	flags.IntVar(&l.EpochGrace, "epoch-grace", l.EpochGrace, "number of previous epochs retained in grace window (1..6 when enabled)")
	logPath := flags.String("log", "", "telemetry and signal log path (- for stdout)")
	logFormat := flags.String("log-format", engine.LogFormatJSONL, "telemetry log format: jsonl or ocsf")
	logMaxBytes := flags.Int64("log-max-bytes", 0, "maximum telemetry log file size in bytes before bounded auto-rotation (0=off; requires file -log)")
	logMaxBackups := flags.Int("log-max-backups", engine.DefaultLogMaxBackups, "number of rotated telemetry log backups to retain (1..16 when -log-max-bytes > 0)")
	webhookURL := flags.String("webhook", "", "async HTTP/HTTPS webhook alert URL")
	webhookSecret := flags.String("webhook-secret", "", "HMAC-SHA256 signing secret for X-Ouroboros-Signature-256 (never echoed)")

	var listen, tlsListen, tlsCertFile, tlsKeyFile, ops, keyFile, sshListen, redisListen, pgListen, mysqlListen, ldapListen, memcachedListen, dnsListen, smtpListen, amqpListen, grpcListen, mqttListen string
	var fedListen, fedPeersRaw, fedKeyFile, nodeID, bundleFile, bundleKeyFile, canaryKeyFile string
	if cmd == "serve" {
		flags.StringVar(&listen, "listen", "127.0.0.1:8080", "decoy HTTP listen address (e.g. 0.0.0.0:8080, :8080, 127.0.0.1:8080)")
		flags.StringVar(&tlsListen, "tls-listen", "", "optional native HTTPS/WSS + passive TLS JA4 decoy listen address (e.g. 0.0.0.0:8443, empty=off)")
		flags.StringVar(&tlsCertFile, "tls-cert", "", "optional PEM certificate file for -tls-listen (must be paired with -tls-key)")
		flags.StringVar(&tlsKeyFile, "tls-key", "", "optional owner-only (0600) PEM private key file for -tls-listen (must be paired with -tls-cert)")
		flags.StringVar(&ops, "console", "127.0.0.1:8081", "observer console loopback address or off")
		flags.StringVar(&keyFile, "key-file", "", "read an owner-only (0600) bearer key file instead of generating a temporary key")
		flags.StringVar(&sshListen, "ssh-listen", "", "optional RFC 4253 SSH banner + HASSH decoy listen address (e.g. 0.0.0.0:2222, empty=off)")
		flags.StringVar(&redisListen, "redis-listen", "", "optional Redis RESP2/RESP3 decoy listen address (e.g. 0.0.0.0:6379, empty=off)")
		flags.StringVar(&pgListen, "pg-listen", "", "optional PostgreSQL v3.0 wire-protocol decoy listen address (e.g. 0.0.0.0:5432, empty=off)")
		flags.StringVar(&mysqlListen, "mysql-listen", "", "optional MySQL Protocol v10 wire-protocol decoy listen address (e.g. 0.0.0.0:3306, empty=off)")
		flags.StringVar(&ldapListen, "ldap-listen", "", "optional RFC 4511 LDAPv3 ASN.1 BER directory decoy listen address (e.g. 0.0.0.0:1389, empty=off)")
		flags.StringVar(&memcachedListen, "memcached-listen", "", "optional Memcached ASCII cache protocol decoy listen address (e.g. 0.0.0.0:11211, empty=off)")
		flags.StringVar(&dnsListen, "dns-listen", "", "optional RFC 1035 UDP DNS OOB canary decoy listen address (e.g. 0.0.0.0:5353, empty=off)")
		flags.StringVar(&smtpListen, "smtp-listen", "", "optional RFC 5321/4954 ESMTP/SMTP decoy listen address (e.g. 0.0.0.0:2525, empty=off)")
		flags.StringVar(&amqpListen, "amqp-listen", "", "optional AMQP 0-9-1 / RabbitMQ message broker decoy listen address (e.g. 0.0.0.0:5672, empty=off)")
		flags.StringVar(&grpcListen, "grpc-listen", "", "optional gRPC / HTTP/2 Cleartext (h2c) wire-protocol decoy listen address (e.g. 0.0.0.0:50051, empty=off)")
		flags.StringVar(&mqttListen, "mqtt-listen", "", "optional MQTT 3.1.1 / 3.1 IoT/OT broker wire-protocol decoy listen address (e.g. 0.0.0.0:1883, empty=off)")
		flags.StringVar(&fedListen, "fed-listen", "", "optional HMAC federation ingest listen address (e.g. 0.0.0.0:8444, empty=off)")
		flags.StringVar(&fedPeersRaw, "fed-peers", "", "optional comma-separated peer federation URLs")
		flags.StringVar(&fedKeyFile, "fed-key-file", "", "owner-only (0600) HMAC shared key file for federation (required with -fed-listen or -fed-peers)")
		flags.StringVar(&nodeID, "node-id", "", "optional federation node ID (default: <slug>-<host>-<worldID[:6]>)")
		flags.StringVar(&bundleFile, "bundle-file", "", "optional signed policy bundle JSON file for /federation/bundle distribution & /control/cluster")
		flags.StringVar(&bundleKeyFile, "bundle-key-file", "", "optional owner-only (0600) HMAC key file for -bundle-file (defaults to -fed-key-file)")
		flags.StringVar(&canaryKeyFile, "canary-key-file", "", "optional owner-only (0600) HMAC shared key file for offline canary tokens (32..128B; empty=scenario_derived)")
	}

	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	raw := config.Default
	if *scenario != "" {
		b, err := boundedFile(*scenario, scene.MaxConfigBytes, false)
		if err != nil {
			return err
		}
		raw = b
	}
	w, err := scene.Compile(raw)
	if err != nil {
		return err
	}
	if err := l.Validate(); err != nil {
		return err
	}
	if err := engine.ValidateLogFormat(*logFormat); err != nil {
		return err
	}
	if *logMaxBytes < 0 {
		return &exitError{code: 2, err: errors.New("-log-max-bytes must be >= 0")}
	}
	if *logMaxBackups < 0 || *logMaxBackups > engine.MaxLogMaxBackups {
		return &exitError{code: 2, err: fmt.Errorf("-log-max-backups must be 0..%d", engine.MaxLogMaxBackups)}
	}
	if *logMaxBytes > 0 && (*logPath == "" || *logPath == "-") {
		return &exitError{code: 2, err: errors.New("-log-max-bytes > 0 requires a file -log path (not empty or '-')")}
	}
	if err := engine.ValidateWebhookURL(*webhookURL); err != nil {
		return err
	}

	fmt.Fprintf(out, "Ouroboros %s · %s (%s) · %s [%s] · %d services · %d tiers\n%s\n",
		version, w.Product(), w.Domain(), w.Version(), w.ID(), len(w.Services()), len(w.Tiers()), l)
	if cmd == "check" {
		return nil
	}

	if (tlsCertFile != "") != (tlsKeyFile != "") {
		return &exitError{code: 2, err: errors.New("-tls-cert and -tls-key must be provided together")}
	}
	if tlsListen == "" && (tlsCertFile != "" || tlsKeyFile != "") {
		return &exitError{code: 2, err: errors.New("-tls-cert and -tls-key require -tls-listen")}
	}

	var tlsCfg *tls.Config
	if tlsListen != "" {
		var cert tls.Certificate
		if tlsCertFile != "" {
			cert, err = tlsfp.LoadCertFiles(tlsCertFile, tlsKeyFile)
			if err != nil {
				return fmt.Errorf("load TLS cert/key: %w", err)
			}
		} else {
			cert, err = tlsfp.GenerateEphemeralCert(w.Domain(), w.Hosts())
			if err != nil {
				return fmt.Errorf("generate ephemeral TLS cert: %w", err)
			}
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		}
	}

	fedListen = strings.TrimSpace(fedListen)
	fedKeyFile = strings.TrimSpace(fedKeyFile)
	bundleFile = strings.TrimSpace(bundleFile)
	bundleKeyFile = strings.TrimSpace(bundleKeyFile)
	canaryKeyFile = strings.TrimSpace(canaryKeyFile)

	var fedPeers []string
	if strings.TrimSpace(fedPeersRaw) != "" {
		for _, part := range strings.Split(fedPeersRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				fedPeers = append(fedPeers, p)
			}
		}
		if len(fedPeers) == 0 {
			return &exitError{code: 2, err: errors.New("-fed-peers must contain at least one peer URL")}
		}
	}
	if bundleKeyFile != "" && bundleFile == "" {
		return &exitError{code: 2, err: errors.New("-bundle-key-file requires -bundle-file")}
	}
	if bundleFile != "" && bundleKeyFile == "" && fedKeyFile == "" {
		return &exitError{code: 2, err: errors.New("-bundle-file requires -bundle-key-file or -fed-key-file")}
	}
	fedEnabled := fedListen != "" || len(fedPeers) > 0
	if !fedEnabled && fedKeyFile != "" && (bundleFile == "" || bundleKeyFile != "") {
		return &exitError{code: 2, err: errors.New("-fed-key-file requires -fed-listen, -fed-peers, or -bundle-file")}
	}

	resolvedNodeID := strings.TrimSpace(nodeID)
	if resolvedNodeID == "" {
		resolvedNodeID = defaultNodeID(w)
	}

	var (
		storeRef     atomic.Pointer[engine.Store]
		fedHub       *federation.Hub
		fedKey       []byte
		canarySecret []byte
		bundlePub    *bundlePublisher
	)
	var opts engine.Options
	opts.LogFormat = *logFormat
	opts.LogMaxBytes = *logMaxBytes
	opts.LogMaxBackups = *logMaxBackups
	opts.WebhookURL = *webhookURL
	opts.WebhookSecret = *webhookSecret

	if canaryKeyFile != "" {
		canarySecret, err = canary.LoadCanaryKeyFile(canaryKeyFile)
		if err != nil {
			return &exitError{code: 2, err: fmt.Errorf("load -canary-key-file: %w", err)}
		}
		defer clear(canarySecret)
		opts.CanarySecret = canarySecret
	}

	if fedEnabled {
		if fedKeyFile == "" {
			return &exitError{code: 2, err: errors.New("-fed-key-file is required when -fed-listen or -fed-peers is enabled")}
		}
		fedKey, err = federation.LoadKeyFile(fedKeyFile)
		if err != nil {
			return fmt.Errorf("load -fed-key-file: %w", err)
		}
		defer clear(fedKey)
		fedHub, err = federation.NewHub(federation.Config{
			NodeID:    resolvedNodeID,
			SharedKey: fedKey,
			Peers:     fedPeers,
			OnPeerVerdict: func(pv federation.PeerVerdict) {
				if st := storeRef.Load(); st != nil {
					st.IngestFederatedVerdict(toEngineFederatedVerdict(pv))
				}
			},
		})
		if err != nil {
			return fmt.Errorf("init federation hub: %w", err)
		}
		hub := fedHub
		opts.OnLocalVerdict = func(v engine.Verdict) {
			hub.Enqueue(toFederationPeerVerdict(v, hub.NodeID()))
		}
	}

	if bundleFile != "" {
		var bundleKey []byte
		if bundleKeyFile != "" {
			bundleKey, err = bundle.LoadKeyFile(bundleKeyFile)
			if err != nil {
				return fmt.Errorf("load -bundle-key-file: %w", err)
			}
		} else if len(fedKey) > 0 {
			bundleKey = append([]byte(nil), fedKey...)
		} else {
			bundleKey, err = bundle.LoadKeyFile(fedKeyFile)
			if err != nil {
				return fmt.Errorf("load -fed-key-file: %w", err)
			}
		}
		defer clear(bundleKey)

		if fedHub != nil && !bytes.Equal(bundleKey, fedKey) {
			if err := fedHub.SetBundleAuthKey(bundleKey); err != nil {
				return fmt.Errorf("set federation bundle auth key: %w", err)
			}
		}
		bundlePub = newBundlePublisher(bundleFile, bundleKey, fedHub)
		defer bundlePub.Close()
		if _, err := bundlePub.LoadAndPublish(); err != nil {
			return err
		}
	}

	if *logPath != "" {
		lw, lc, err := engine.OpenLogWriter(*logPath, out)
		if err != nil {
			return fmt.Errorf("open -log: %w", err)
		}
		opts.LogWriter = lw
		opts.LogCloser = lc
		opts.LogTarget = *logPath
	}
	store, err := engine.New(w, l, opts)
	if len(canarySecret) > 0 {
		clear(canarySecret)
		opts.CanarySecret = nil
	}
	if err != nil {
		if opts.LogCloser != nil {
			_ = opts.LogCloser.Close()
		}
		return err
	}
	storeRef.Store(store)
	defer func() { _ = store.Close() }()
	stopStreams := context.AfterFunc(ctx, store.CloseVerdictStreams)
	defer stopStreams()

	public, err := server.Listen(listen)
	if err != nil {
		return err
	}
	defer public.Close()

	targetURL := "http://" + public.Addr().String() + "/"
	launchURL := browserTargetURL(public.Addr().String())

	writeTimeout := server.DefaultWriteTimeout
	if need := l.DelayMax + 8*time.Second; need > writeTimeout {
		writeTimeout = need
	}

	siteHandler := site.New(store)
	endpoints := []server.Endpoint{{
		Listener:        public,
		Handler:         siteHandler,
		Connections:     128,
		StrictAuthority: false,
		WriteTimeout:    writeTimeout,
	}}

	var tlsLn net.Listener
	if tlsListen != "" {
		tlsLn, err = server.Listen(tlsListen)
		if err != nil {
			return fmt.Errorf("listen -tls-listen: %w", err)
		}
		defer tlsLn.Close()
		cfgCopy := tlsCfg
		endpoints = append(endpoints, server.Endpoint{
			Listener:        tlsLn,
			Handler:         siteHandler,
			Connections:     128,
			StrictAuthority: false,
			WriteTimeout:    writeTimeout,
			ConnContext:     tlsfp.ConnContext,
			WrapListener: func(inner net.Listener) net.Listener {
				return tlsfp.WrapListener(inner, cfgCopy)
			},
		})
	}

	observer := "off"
	var front *console.Console
	if ops != "off" {
		local, err := server.Local(ops)
		if err != nil {
			return err
		}
		defer local.Close()
		key, err := accessKey(keyFile)
		if err != nil {
			return err
		}
		front, err = console.New(store, launchURL, key, version)
		if err != nil {
			return err
		}
		endpoints = append(endpoints, server.Endpoint{
			Listener:        local,
			Handler:         front,
			Connections:     32,
			StrictAuthority: true,
		})
		observer = "http://" + local.Addr().String() + "/"
		if keyFile == "" {
			observer += "#key=" + key
		}
	} else if keyFile != "" {
		return errors.New("-key-file requires an observer")
	}

	var decoys []func(context.Context) error

	var fedLn net.Listener
	if fedHub != nil {
		if fedListen != "" {
			fedLn, err = server.Listen(fedListen)
			if err != nil {
				return fmt.Errorf("listen -fed-listen: %w", err)
			}
			defer fedLn.Close()
			endpoints = append(endpoints, server.Endpoint{
				Listener:        fedLn,
				Handler:         fedHub.Handler(),
				Connections:     32,
				StrictAuthority: false,
			})
		}
		hub := fedHub
		decoys = append(decoys, func(runCtx context.Context) error {
			return hub.StartPusher(runCtx)
		})
	}

	if front != nil {
		hub := fedHub
		pub := bundlePub
		nodeName := resolvedNodeID
		fedListenAddr := ""
		if fedLn != nil {
			fedListenAddr = fedLn.Addr().String()
		}
		front.SetClusterProvider(func() console.ClusterState {
			return buildClusterState(version, nodeName, fedListenAddr, hub, pub)
		})
	}

	var sshLn net.Listener
	if sshListen != "" {
		sshLn, err = server.Listen(sshListen)
		if err != nil {
			return fmt.Errorf("listen -ssh-listen: %w", err)
		}
		defer sshLn.Close()
		sshCfg := sshdecoy.DefaultConfig()
		sshCfg.DelayMin = l.DelayMin
		sshCfg.DelayMax = l.DelayMax
		sshSrv := sshdecoy.New(store, sshCfg)
		ln := sshLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return sshSrv.Serve(runCtx, ln)
		})
	}

	var redisLn net.Listener
	if redisListen != "" {
		redisLn, err = server.Listen(redisListen)
		if err != nil {
			return fmt.Errorf("listen -redis-listen: %w", err)
		}
		defer redisLn.Close()
		redisCfg := redisdecoy.DefaultConfig()
		redisCfg.World = w
		redisCfg.DelayMin = l.DelayMin
		redisCfg.DelayMax = l.DelayMax
		redisCfg.TokenChannel = scene.ChannelRedis
		redisCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		redisCfg.MintToken = func(req redisdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelRedis
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		redisCfg.OnProbe = func(p redisdecoy.Probe) {
			_, _ = store.RecordRedisProbe(toEngineRedisProbe(p))
		}
		redisSrv := redisdecoy.New(redisCfg)
		ln := redisLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return redisSrv.Serve(runCtx, ln)
		})
	}

	var pgLn net.Listener
	if pgListen != "" {
		pgLn, err = server.Listen(pgListen)
		if err != nil {
			return fmt.Errorf("listen -pg-listen: %w", err)
		}
		defer pgLn.Close()
		pgCfg := pgdecoy.DefaultConfig()
		pgCfg.World = w
		pgCfg.DelayMin = l.DelayMin
		pgCfg.DelayMax = l.DelayMax
		pgCfg.TokenChannel = scene.ChannelPostgres
		pgCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		pgCfg.MintToken = func(req pgdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelPostgres
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		pgCfg.OnProbe = func(p pgdecoy.Probe) {
			_, _ = store.RecordPGProbe(toEnginePGProbe(p))
		}
		pgSrv := pgdecoy.New(pgCfg)
		ln := pgLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return pgSrv.Serve(runCtx, ln)
		})
	}

	var mysqlLn net.Listener
	if mysqlListen != "" {
		mysqlLn, err = server.Listen(mysqlListen)
		if err != nil {
			return fmt.Errorf("listen -mysql-listen: %w", err)
		}
		defer mysqlLn.Close()
		mysqlCfg := mysqldecoy.DefaultConfig()
		mysqlCfg.World = w
		mysqlCfg.DelayMin = l.DelayMin
		mysqlCfg.DelayMax = l.DelayMax
		mysqlCfg.TokenChannel = scene.ChannelMySQL
		mysqlCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		mysqlCfg.MintToken = func(req mysqldecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelMySQL
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		mysqlCfg.OnProbe = func(p mysqldecoy.Probe) {
			_, _ = store.RecordMySQLProbe(toEngineMySQLProbe(p))
		}
		mysqlSrv := mysqldecoy.New(mysqlCfg)
		ln := mysqlLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return mysqlSrv.Serve(runCtx, ln)
		})
	}

	var ldapLn net.Listener
	if ldapListen != "" {
		ldapLn, err = server.Listen(ldapListen)
		if err != nil {
			return fmt.Errorf("listen -ldap-listen: %w", err)
		}
		defer ldapLn.Close()
		ldapCfg := ldapdecoy.DefaultConfig()
		ldapCfg.World = w
		ldapCfg.DelayMin = l.DelayMin
		ldapCfg.DelayMax = l.DelayMax
		ldapCfg.TokenChannel = scene.ChannelLDAP
		ldapCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		ldapCfg.MintToken = func(req ldapdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelLDAP
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		ldapCfg.OnProbe = func(p ldapdecoy.Probe) {
			_, _ = store.RecordLDAPProbe(toEngineLDAPProbe(p))
		}
		ldapSrv := ldapdecoy.New(ldapCfg)
		ln := ldapLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return ldapSrv.Serve(runCtx, ln)
		})
	}

	var memcachedLn net.Listener
	if memcachedListen != "" {
		memcachedLn, err = server.Listen(memcachedListen)
		if err != nil {
			return fmt.Errorf("listen -memcached-listen: %w", err)
		}
		defer memcachedLn.Close()
		mcCfg := memcacheddecoy.DefaultConfig()
		mcCfg.World = w
		mcCfg.DelayMin = l.DelayMin
		mcCfg.DelayMax = l.DelayMax
		mcCfg.TokenChannel = scene.ChannelMemcached
		mcCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		mcCfg.MintToken = func(req memcacheddecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelMemcached
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		mcCfg.OnProbe = func(p memcacheddecoy.Probe) {
			_, _ = store.RecordMemcachedProbe(toEngineMemcachedProbe(p))
		}
		mcSrv := memcacheddecoy.New(mcCfg)
		ln := memcachedLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return mcSrv.Serve(runCtx, ln)
		})
	}

	var dnsPC net.PacketConn
	if dnsListen != "" {
		dnsPC, err = listenUDP(dnsListen)
		if err != nil {
			return fmt.Errorf("listen -dns-listen: %w", err)
		}
		defer dnsPC.Close()
		dnsCfg := dnsdecoy.DefaultConfig()
		dnsCfg.World = w
		dnsCfg.TokenChannel = scene.ChannelDNS
		dnsCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		dnsCfg.MintToken = func(req dnsdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelDNS
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		dnsCfg.OnProbe = func(p dnsdecoy.Probe) {
			_, _ = store.RecordDNSProbe(toEngineDNSProbe(p))
		}
		dnsSrv := dnsdecoy.New(dnsCfg)
		pc := dnsPC
		decoys = append(decoys, func(runCtx context.Context) error {
			return dnsSrv.Serve(runCtx, pc)
		})
	}

	var smtpLn net.Listener
	if smtpListen != "" {
		smtpLn, err = server.Listen(smtpListen)
		if err != nil {
			return fmt.Errorf("listen -smtp-listen: %w", err)
		}
		defer smtpLn.Close()
		smtpCfg := smtpdecoy.DefaultConfig()
		smtpCfg.World = w
		smtpCfg.DelayMin = l.DelayMin
		smtpCfg.DelayMax = l.DelayMax
		smtpCfg.TokenChannel = scene.ChannelSMTP
		smtpCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		smtpCfg.MintToken = func(req smtpdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelSMTP
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		smtpCfg.OnProbe = func(p smtpdecoy.Probe) {
			_, _ = store.RecordSMTPProbe(toEngineSMTPProbe(p))
		}
		smtpSrv := smtpdecoy.New(smtpCfg)
		ln := smtpLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return smtpSrv.Serve(runCtx, ln)
		})
	}

	var amqpLn net.Listener
	if amqpListen != "" {
		amqpLn, err = server.Listen(amqpListen)
		if err != nil {
			return fmt.Errorf("listen -amqp-listen: %w", err)
		}
		defer amqpLn.Close()
		amqpCfg := amqpdecoy.DefaultConfig()
		amqpCfg.World = w
		amqpCfg.DelayMin = l.DelayMin
		amqpCfg.DelayMax = l.DelayMax
		amqpCfg.TokenChannel = scene.ChannelAMQP
		amqpCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		amqpCfg.MintToken = func(req amqpdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelAMQP
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		amqpCfg.OnProbe = func(p amqpdecoy.Probe) {
			_, _ = store.RecordAMQPProbe(toEngineAMQPProbe(p))
		}
		amqpSrv := amqpdecoy.New(amqpCfg)
		ln := amqpLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return amqpSrv.Serve(runCtx, ln)
		})
	}

	var grpcLn net.Listener
	if grpcListen != "" {
		grpcLn, err = server.Listen(grpcListen)
		if err != nil {
			return fmt.Errorf("listen -grpc-listen: %w", err)
		}
		defer grpcLn.Close()
		grpcCfg := grpcdecoy.DefaultConfig()
		grpcCfg.World = w
		grpcCfg.DelayMin = l.DelayMin
		grpcCfg.DelayMax = l.DelayMax
		grpcCfg.TokenChannel = scene.ChannelGRPC
		grpcCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		grpcCfg.MintToken = func(req grpcdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelGRPC
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		grpcCfg.OnProbe = func(p grpcdecoy.Probe) {
			_, _ = store.RecordGRPCProbe(toEngineGRPCProbe(p))
		}
		grpcSrv := grpcdecoy.New(grpcCfg)
		ln := grpcLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return grpcSrv.Serve(runCtx, ln)
		})
	}

	var mqttLn net.Listener
	if mqttListen != "" {
		mqttLn, err = server.Listen(mqttListen)
		if err != nil {
			return fmt.Errorf("listen -mqtt-listen: %w", err)
		}
		defer mqttLn.Close()
		mqttCfg := mqttdecoy.DefaultConfig()
		mqttCfg.World = w
		mqttCfg.DelayMin = l.DelayMin
		mqttCfg.DelayMax = l.DelayMax
		mqttCfg.TokenChannel = scene.ChannelMQTT
		mqttCfg.SigningKey = store.EpochWindow().Current.SigningKey
		mqttCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		mqttCfg.MintToken = func(req mqttdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelMQTT
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		mqttCfg.OnProbe = func(p mqttdecoy.Probe) {
			_, _ = store.RecordMQTTProbe(toEngineMQTTProbe(p))
		}
		mqttSrv := mqttdecoy.New(mqttCfg)
		ln := mqttLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return mqttSrv.Serve(runCtx, ln)
		})
	}

	fmt.Fprintln(out, "Target:", targetURL)
	if tlsLn != nil {
		tlsMode := "ephemeral self-signed"
		if tlsCertFile != "" {
			tlsMode = "PEM cert"
		}
		fmt.Fprintf(out, "TLS Decoy: https://%s/ (%s, JA4 enabled)\n", tlsLn.Addr().String(), tlsMode)
	}
	fmt.Fprintln(out, "Observer (loopback-only):", observer)
	if sshLn != nil {
		fmt.Fprintln(out, "SSH Decoy:", sshLn.Addr().String())
	}
	if redisLn != nil {
		fmt.Fprintln(out, "Redis Decoy:", redisLn.Addr().String())
	}
	if pgLn != nil {
		fmt.Fprintln(out, "PostgreSQL Decoy:", pgLn.Addr().String())
	}
	if mysqlLn != nil {
		fmt.Fprintln(out, "MySQL Decoy:", mysqlLn.Addr().String())
	}
	if ldapLn != nil {
		fmt.Fprintln(out, "LDAP Decoy:", ldapLn.Addr().String())
	}
	if memcachedLn != nil {
		fmt.Fprintln(out, "Memcached Decoy:", memcachedLn.Addr().String())
	}
	if dnsPC != nil {
		fmt.Fprintln(out, "DNS Decoy:", dnsPC.LocalAddr().String())
	}
	if smtpLn != nil {
		fmt.Fprintln(out, "SMTP Decoy:", smtpLn.Addr().String())
	}
	if amqpLn != nil {
		fmt.Fprintln(out, "AMQP Decoy:", amqpLn.Addr().String())
	}
	if grpcLn != nil {
		fmt.Fprintln(out, "gRPC Decoy:", grpcLn.Addr().String())
	}
	if mqttLn != nil {
		fmt.Fprintln(out, "MQTT Decoy:", mqttLn.Addr().String())
	}
	if fedHub != nil {
		fedListenLabel := "off"
		if fedLn != nil {
			fedListenLabel = fedLn.Addr().String()
		}
		fmt.Fprintf(out, "Federation: node=%s listen=%s peers=%d\n", fedHub.NodeID(), fedListenLabel, len(fedPeers))
	}
	if bundlePub != nil {
		bm := bundlePub.Snapshot()
		fmt.Fprintf(out, "Signed Bundle: id=%s rev=%d key_id=%s etag=%s size=%dB\n",
			bm.BundleID, bm.Revision, bm.KeyID, bm.ETag, bm.SizeBytes)
	}
	if l.EpochInterval > 0 {
		fmt.Fprintf(out, "Epoch MTD: interval=%s grace=%d\n", l.EpochInterval, l.EpochGrace)
	}
	if canaryKeyFile != "" {
		fmt.Fprintln(out, "Canary Key Mode: explicit_hmac (0600 shared key loaded)")
	}
	if *logPath != "" {
		if *logMaxBytes > 0 {
			backups := *logMaxBackups
			if backups == 0 {
				backups = engine.DefaultLogMaxBackups
			}
			fmt.Fprintf(out, "Telemetry Log (%s): %s (rotate=%dB backups=%d)\n", strings.ToUpper(*logFormat), *logPath, *logMaxBytes, backups)
		} else {
			fmt.Fprintf(out, "Telemetry Log (%s): %s\n", strings.ToUpper(*logFormat), *logPath)
		}
	}
	if *webhookURL != "" {
		if *webhookSecret != "" {
			fmt.Fprintln(out, "Alert Webhook:", *webhookURL, "(HMAC-SHA256 signed)")
		} else {
			fmt.Fprintln(out, "Alert Webhook:", *webhookURL)
		}
	}

	var hupCh chan os.Signal
	if bundlePub != nil {
		hupCh = make(chan os.Signal, 1)
		signal.Notify(hupCh, syscall.SIGHUP)
		defer signal.Stop(hupCh)
	}

	fmt.Fprintln(out, "Synthetic active-defense decoy only. SIGINT or SIGTERM to stop.")

	if bundlePub != nil {
		stopBundleReload := startBundleSIGHUPReloader(ctx, hupCh, bundlePub, out)
		defer stopBundleReload()
	}

	if len(decoys) == 0 {
		return server.Run(ctx, store.Sweep, endpoints...)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	stopRunStreams := context.AfterFunc(runCtx, store.CloseVerdictStreams)
	defer stopRunStreams()

	decoyErrs := make(chan error, len(decoys))
	for _, fn := range decoys {
		serveFn := fn
		go func() {
			err := serveFn(runCtx)
			if err != nil && runCtx.Err() == nil {
				cancelRun()
			}
			decoyErrs <- err
		}()
	}

	httpErr := server.Run(runCtx, store.Sweep, endpoints...)
	cancelRun()
	var firstDecoyErr error
	for range decoys {
		if err := <-decoyErrs; err != nil && firstDecoyErr == nil {
			firstDecoyErr = err
		}
	}
	if httpErr != nil {
		return httpErr
	}
	return firstDecoyErr
}

func listenUDP(addr string) (net.PacketConn, error) {
	if strings.HasPrefix(addr, ":") {
		rawPort := addr[1:]
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 0 || p > 65535 || strconv.Itoa(p) != rawPort {
			return nil, fmt.Errorf("expected a numeric IP:port or :port address, got %q", addr)
		}
		return net.ListenPacket("udp", addr)
	}
	a, err := netip.ParseAddrPort(addr)
	if err != nil || a.Addr().Zone() != "" || a.Addr().Is4In6() {
		return nil, fmt.Errorf("expected a numeric IP:port or :port address, got %q", addr)
	}
	return net.ListenPacket("udp", a.String())
}

func toEngineRedisProbe(p redisdecoy.Probe) engine.RedisProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.RedisProbe{
		IP:              p.IP,
		ClientName:      p.ClientName,
		AuthUser:        p.AuthUser,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Commands:        p.Commands,
		CommandCount:    p.CommandCount,
		SensitiveKeys:   p.SensitiveKeys,
		IssuedTokens:    issued,
		ProtocolVersion: p.ProtocolVersion,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func toEnginePGProbe(p pgdecoy.Probe) engine.PGProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.PGProbe{
		IP:              p.IP,
		User:            p.User,
		Database:        p.Database,
		ApplicationName: p.ApplicationName,
		SSLRequested:    p.SSLRequested,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Queries:         p.Queries,
		QueryCount:      p.QueryCount,
		SensitiveTables: p.SensitiveTables,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func toEngineMySQLProbe(p mysqldecoy.Probe) engine.MySQLProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.MySQLProbe{
		IP:              p.IP,
		User:            p.User,
		Database:        p.Database,
		AuthPlugin:      p.AuthPlugin,
		ClientName:      p.ClientName,
		ProgramName:     p.ProgramName,
		ClientOS:        p.ClientOS,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Queries:         p.Queries,
		QueryCount:      p.QueryCount,
		SensitiveTables: p.SensitiveTables,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func toEngineLDAPProbe(p ldapdecoy.Probe) engine.LDAPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.LDAPProbe{
		IP:                p.IP,
		BindDN:            p.BindDN,
		AuthMethod:        p.AuthMethod,
		AuthAttempted:     p.AuthAttempted,
		TokenValid:        p.TokenValid,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		TokenClaims:       p.TokenClaims,
		ForgedToken:       p.ForgedToken,
		StartTLSRequested: p.StartTLSRequested,
		Operations:        p.Operations,
		OpCount:           p.OpCount,
		SearchBases:       p.SearchBases,
		SearchFilters:     p.SearchFilters,
		WriteAttempted:    p.WriteAttempted,
		IssuedTokens:      issued,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func toEngineMemcachedProbe(p memcacheddecoy.Probe) engine.MemcachedProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.MemcachedProbe{
		IP:              p.IP,
		ClientTag:       p.ClientTag,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Commands:        p.Commands,
		CommandCount:    p.CommandCount,
		SensitiveKeys:   p.SensitiveKeys,
		WrittenKeys:     p.WrittenKeys,
		WritesAttempted: p.WritesAttempted,
		StatsEnumerated: p.StatsEnumerated,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func toEngineDNSProbe(p dnsdecoy.Probe) engine.DNSProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.DNSProbe{
		IP:            p.IP,
		QName:         p.QName,
		RawQName:      p.RawQName,
		QType:         p.QType,
		QClass:        p.QClass,
		RCode:         p.RCode,
		IsCanary:      p.IsCanary,
		TokenValid:    p.TokenValid,
		TokenFormat:   p.TokenFormat,
		TokenEpochLag: p.TokenEpochLag,
		TokenClaims:   p.TokenClaims,
		ForgedToken:   p.ForgedToken,
		ExfilLabel:    p.ExfilLabel,
		AnswerSummary: p.AnswerSummary,
		IssuedTokens:  issued,
		BytesRead:     p.BytesRead,
		BytesWritten:  p.BytesWritten,
	}
}

func toEngineSMTPProbe(p smtpdecoy.Probe) engine.SMTPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.SMTPProbe{
		IP:            p.IP,
		HeloHost:      p.HeloHost,
		AuthMechanism: p.AuthMechanism,
		AuthUser:      p.AuthUser,
		AuthAttempted: p.AuthAttempted,
		TokenValid:    p.TokenValid,
		TokenFormat:   p.TokenFormat,
		TokenEpochLag: p.TokenEpochLag,
		TokenClaims:   p.TokenClaims,
		ForgedToken:   p.ForgedToken,
		Commands:      p.Commands,
		CommandCount:  p.CommandCount,
		MailFrom:      p.MailFrom,
		RcptTo:        p.RcptTo,
		VrfyQueries:   p.VrfyQueries,
		DataReceived:  p.DataReceived,
		DataBytes:     p.DataBytes,
		MessageID:     p.MessageID,
		IssuedTokens:  issued,
		BytesRead:     p.BytesRead,
		BytesWritten:  p.BytesWritten,
		StallMS:       p.StallMS,
	}
}

func toEngineAMQPProbe(p amqpdecoy.Probe) engine.AMQPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.AMQPProbe{
		RemoteIP:        remoteIP,
		ClientProduct:   p.ClientProduct,
		ClientPlatform:  p.ClientPlatform,
		ConnectionName:  p.ConnectionName,
		Mechanism:       p.Mechanism,
		Username:        p.Username,
		VHost:           p.VHost,
		AuthAttempted:   p.AuthAttempted,
		Operations:      p.Operations,
		QueuesAccessed:  p.QueuesAccessed,
		FramesSeen:      p.FramesSeen,
		WriteAttempted:  p.WriteAttempted,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func toEngineGRPCProbe(p grpcdecoy.Probe) engine.GRPCProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.GRPCProbe{
		RemoteIP:          remoteIP,
		Authority:         p.Authority,
		UserAgent:         p.UserAgent,
		ClientTag:         p.ClientTag,
		Methods:           p.Methods,
		Services:          p.Services,
		ReflectionQueried: p.ReflectionQueried,
		HealthChecked:     p.HealthChecked,
		CompressedFrame:   p.CompressedFrame,
		FramesSeen:        p.FramesSeen,
		StreamsSeen:       p.StreamsSeen,
		TokenIssued:       p.TokenIssued,
		IssuedTokens:      issued,
		TokenRedeemed:     p.TokenRedeemed,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		RedeemedClaims:    p.RedeemedClaims,
		RedeemedChannel:   p.RedeemedChannel,
		RedeemedWorker:    p.RedeemedWorker,
		ForgedToken:       p.ForgedToken,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func toEngineMQTTProbe(p mqttdecoy.Probe) engine.MQTTProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.MQTTProbe{
		RemoteIP:          remoteIP,
		ProtocolName:      p.ProtocolName,
		ProtocolLevel:     p.ProtocolLevel,
		ClientID:          p.ClientID,
		Username:          p.Username,
		PasswordLen:       p.PasswordLen,
		CleanSession:      p.CleanSession,
		KeepAlive:         p.KeepAlive,
		WillTopic:         p.WillTopic,
		AuthAttempted:     p.AuthAttempted,
		Subscriptions:     p.Subscriptions,
		PublishedTopics:   p.PublishedTopics,
		PublishedSnippets: p.PublishedSnippets,
		Operations:        p.Operations,
		PacketsSeen:       p.PacketsSeen,
		RetainedPushed:    p.RetainedPushed,
		WriteAttempted:    p.WriteAttempted,
		CleanDisconnect:   p.CleanDisconnect,
		TokenIssued:       p.TokenIssued,
		IssuedTokens:      issued,
		TokenRedeemed:     p.TokenRedeemed,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		RedeemedClaims:    p.RedeemedClaims,
		RedeemedChannel:   p.RedeemedChannel,
		RedeemedWorker:    p.RedeemedWorker,
		ForgedToken:       p.ForgedToken,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func browserTargetURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr + "/"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}

func boundedFile(path string, limit int64, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a regular file within size limit")
	}
	if private && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("key file must have owner-only permissions")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, errors.New("input changed while opening")
	}
	if private && runtime.GOOS != "windows" && opened.Mode().Perm()&0077 != 0 {
		return nil, errors.New("key file must have owner-only permissions")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("file exceeds limit")
	}
	return b, nil
}

func accessKey(path string) (string, error) {
	if path == "" {
		var a [32]byte
		if _, err := rand.Read(a[:]); err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(a[:]), nil
	}
	b, err := boundedFile(path, 132, true)
	if err != nil {
		return "", err
	}
	k := strings.TrimSpace(string(b))
	if len(k) < 32 || len(k) > 128 || strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return "", errors.New("expected 32..128 URL-safe key characters")
	}
	return k, nil
}

func runDoctor(ctx context.Context, flags *flag.FlagSet, args []string, out io.Writer) error {
	scenarioPath := flags.String("scenario", "", "path to scenario JSON for OpSec & schema audit")
	keyFile := flags.String("key-file", "", "path to 0600 observer console Bearer key file")
	fedKeyFile := flags.String("fed-key-file", "", "path to 0600 HMAC federation shared key file")
	tlsCert := flags.String("tls-cert", "", "path to PEM TLS certificate file (paired with -tls-key)")
	tlsKey := flags.String("tls-key", "", "path to 0600 PEM TLS private key file (paired with -tls-cert)")
	planPath := flags.String("plan", "", "path to ouroboros-edge defense-plan.json or directory")
	bundleDir := flags.String("dir", "", "path to ouroboros-bridge compiled output directory")
	bundleFile := flags.String("bundle-file", "", "path to HMAC-SHA256 signed policy bundle JSON (paired with -bundle-key-file)")
	bundleKeyFile := flags.String("bundle-key-file", "", "path to 0600 HMAC key file for -bundle-file")
	liveConsole := flags.String("live-console", "", "loopback observer console base URL (requires -key-file)")
	asJSON := flags.Bool("json", false, "emit structured ouroboros-doctor-v1 JSON report to stdout")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: 2, err: err}
	}
	if flags.NArg() != 0 {
		return &exitError{code: 2, err: errors.New("unexpected positional arguments")}
	}

	opts := doctor.Options{
		ScenarioPath:   strings.TrimSpace(*scenarioPath),
		ConsoleKeyFile: strings.TrimSpace(*keyFile),
		FedKeyFile:     strings.TrimSpace(*fedKeyFile),
		TLSCertFile:    strings.TrimSpace(*tlsCert),
		TLSKeyFile:     strings.TrimSpace(*tlsKey),
		PlanPath:       strings.TrimSpace(*planPath),
		BundleDir:      strings.TrimSpace(*bundleDir),
		BundleFile:     strings.TrimSpace(*bundleFile),
		BundleKeyFile:  strings.TrimSpace(*bundleKeyFile),
		LiveConsoleURL: strings.TrimSpace(*liveConsole),
	}
	if opts.ScenarioPath == "" &&
		opts.ConsoleKeyFile == "" &&
		opts.FedKeyFile == "" &&
		opts.TLSCertFile == "" &&
		opts.TLSKeyFile == "" &&
		opts.PlanPath == "" &&
		opts.BundleDir == "" &&
		opts.BundleFile == "" &&
		opts.BundleKeyFile == "" &&
		opts.LiveConsoleURL == "" {
		return &exitError{code: 2, err: errors.New("at least one doctor check target flag (-scenario, -key-file, -fed-key-file, -tls-cert/-tls-key, -plan, -dir, -bundle-file/-bundle-key-file, or -live-console) is required")}
	}

	rep := doctor.Run(ctx, opts)
	var rendered []byte
	if *asJSON {
		rendered = doctor.FormatJSON(rep)
	} else {
		rendered = []byte(doctor.FormatText(rep))
	}
	if _, err := out.Write(rendered); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write doctor report: %w", err)}
	}
	if !rep.Passed {
		return &exitError{code: 1, err: fmt.Errorf("doctor checks failed (%d fail, %d warn, %d pass)", rep.FailCount, rep.WarnCount, rep.PassCount)}
	}
	return nil
}

func runForensics(flags *flag.FlagSet, args []string, in io.Reader, out io.Writer) error {
	inPath := flags.String("in", "", "input telemetry JSONL/OCSF file path or - for stdin (required)")
	format := flags.String("format", "markdown", "output format: markdown, json, sigma, iocs-csv, timeline, or timeline-json")
	outPath := flags.String("out", "-", "output file path or - for stdout")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: 2, err: err}
	}
	if flags.NArg() != 0 {
		return &exitError{code: 2, err: errors.New("unexpected positional arguments")}
	}
	if strings.TrimSpace(*inPath) == "" {
		return &exitError{code: 2, err: errors.New("-in is required (path to JSONL/OCSF file or - for stdin)")}
	}

	fmtName := strings.ToLower(strings.TrimSpace(*format))
	switch fmtName {
	case "markdown", "json", "sigma", "iocs-csv", "timeline", "timeline-json":
	default:
		return &exitError{code: 2, err: fmt.Errorf("invalid -format %q: must be markdown, json, sigma, iocs-csv, timeline, or timeline-json", *format)}
	}

	if strings.TrimSpace(*outPath) == "" {
		return &exitError{code: 2, err: errors.New("-out must not be empty")}
	}

	var (
		rep *forensics.Report
		err error
	)
	if *inPath == "-" {
		if in == nil {
			in = strings.NewReader("")
		}
		rep, err = forensics.Analyze(in)
	} else {
		rep, err = forensics.AnalyzeFile(*inPath)
	}
	if err != nil {
		return &exitError{code: 1, err: fmt.Errorf("forensics analyze: %w", err)}
	}

	var rendered []byte
	switch fmtName {
	case "markdown":
		rendered = forensics.RenderMarkdown(rep)
	case "json":
		rendered = forensics.RenderJSON(rep)
	case "sigma":
		rendered = forensics.RenderSigmaYAML(rep)
	case "iocs-csv":
		rendered = forensics.RenderIOCsCSV(rep)
	case "timeline":
		rendered = []byte(forensics.RenderTimelineMarkdown(rep))
	case "timeline-json":
		rendered, err = forensics.RenderTimelineJSON(rep)
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("forensics render timeline-json: %w", err)}
		}
	}

	if *outPath == "-" {
		if _, err := out.Write(rendered); err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write stdout: %w", err)}
		}
		return nil
	}
	if err := atomicWriteFile(*outPath, rendered, 0644); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
	}
	fmt.Fprintf(out, "Forensics (%s): %s (%d bytes, %d campaigns, %d MITRE techniques)\n",
		fmtName, *outPath, len(rendered), rep.Summary.CampaignsTotal, rep.Summary.MITRECount)
	return nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to overwrite symlink output path")
		}
		if info.IsDir() {
			return errors.New("output path is a directory")
		}
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ouroboros-forensics-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func defaultNodeID(w *scene.World) string {
	slug := w.BrandSlug()
	if slug == "" {
		slug = "node"
	}
	host, _ := os.Hostname()
	var hb strings.Builder
	for i := 0; i < len(host) && hb.Len() < 32; i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			hb.WriteByte(c)
		}
	}
	cleanHost := strings.Trim(hb.String(), "-_.")
	if cleanHost == "" {
		cleanHost = "local"
	}
	wid := w.ID()
	if len(wid) > 6 {
		wid = wid[:6]
	}
	if wid == "" {
		wid = "000000"
	}
	return fmt.Sprintf("%s-%s-%s", slug, cleanHost, wid)
}

func toEngineFederatedVerdict(pv federation.PeerVerdict) engine.FederatedVerdict {
	return engine.FederatedVerdict{
		IP:              pv.IP,
		CampaignID:      pv.CampaignID,
		OriginNodeID:    pv.OriginNodeID,
		RecommendedTier: pv.RecommendedTier,
		Action:          pv.Action,
		MaxSeverity:     pv.MaxSeverity,
		Depth:           pv.Depth,
		WorkerCount:     pv.WorkerCount,
		Correlations:    pv.Correlations,
		ObservedAt:      pv.ObservedAt,
		ExpiresAt:       pv.ExpiresAt,
	}
}

func toFederationPeerVerdict(v engine.Verdict, nodeID string) federation.PeerVerdict {
	return federation.PeerVerdict{
		IP:              v.IP,
		CampaignID:      v.CampaignID,
		OriginNodeID:    nodeID,
		RecommendedTier: v.RecommendedTier,
		Action:          v.Action,
		MaxSeverity:     v.MaxSeverity,
		Depth:           v.Depth,
		WorkerCount:     v.WorkerCount,
		Correlations:    v.Correlations,
	}
}

type bundlePublisher struct {
	path   string
	key    []byte
	fedHub *federation.Hub

	mu      sync.Mutex
	current atomic.Pointer[console.ClusterBundle]
}

func newBundlePublisher(path string, key []byte, fedHub *federation.Hub) *bundlePublisher {
	return &bundlePublisher{
		path:   path,
		key:    append([]byte(nil), key...),
		fedHub: fedHub,
	}
}

func (p *bundlePublisher) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.key)
	p.key = nil
}

func (p *bundlePublisher) Snapshot() console.ClusterBundle {
	if p == nil {
		return console.ClusterBundle{}
	}
	if cur := p.current.Load(); cur != nil {
		return *cur
	}
	return console.ClusterBundle{}
}

func (p *bundlePublisher) LoadAndPublish() (console.ClusterBundle, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.key) == 0 {
		return console.ClusterBundle{}, errors.New("bundle publisher closed")
	}

	raw, err := bundle.ReadFile(p.path)
	if err != nil {
		return console.ClusterBundle{}, safeWrapBundleErr("read -bundle-file", err, p.key)
	}

	var minRev uint64
	if cur := p.current.Load(); cur != nil {
		minRev = cur.Revision
	}
	verified, err := bundle.Verify(raw, bundle.VerifyOptions{
		Key:           p.key,
		MinRevision:   minRev,
		StrictGreater: false,
	})
	if err != nil {
		return console.ClusterBundle{}, safeWrapBundleErr("verify -bundle-file", err, p.key)
	}

	publishedAt := time.Now().UTC()
	etag := `"` + verified.RawSHA256[:16] + `"`
	sizeBytes := len(raw)

	if p.fedHub != nil {
		if err := p.fedHub.SetBundleBytes(raw, verified.Bundle.Revision, verified.Bundle.BundleID); err != nil {
			return console.ClusterBundle{}, safeWrapBundleErr("publish bundle to federation hub", err, p.key)
		}
		if bs := p.fedHub.BundleStatus(); bs.Published {
			etag = bs.ETag
			sizeBytes = bs.SizeBytes
			if !bs.PublishedAt.IsZero() {
				publishedAt = bs.PublishedAt.UTC()
			}
		}
	}

	meta := console.ClusterBundle{
		Published:    true,
		Revision:     verified.Bundle.Revision,
		BundleID:     verified.Bundle.BundleID,
		Issuer:       verified.Bundle.Issuer,
		KeyID:        verified.Bundle.KeyID,
		IssuedAt:     verified.Bundle.IssuedAt,
		ExpiresAt:    verified.Bundle.ExpiresAt,
		PolicySHA256: verified.Bundle.PolicySHA256,
		ETag:         etag,
		SizeBytes:    sizeBytes,
		PublishedAt:  publishedAt.Format(time.RFC3339),
	}
	p.current.Store(&meta)
	return meta, nil
}

func startBundleSIGHUPReloader(parent context.Context, hupCh chan os.Signal, pub *bundlePublisher, out io.Writer) func() {
	reloadCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for {
			select {
			case <-reloadCtx.Done():
				return
			case <-hupCh:
				meta, err := pub.LoadAndPublish()
				if err != nil {
					if out != nil {
						fmt.Fprintf(out, "Bundle Reload: status=error path=%q err=%q\n", pub.path, err.Error())
					}
					continue
				}
				if out != nil {
					fmt.Fprintf(out, "Bundle Reload: status=ok bundle_id=%s revision=%d key_id=%s etag=%s size=%dB\n",
						meta.BundleID, meta.Revision, meta.KeyID, meta.ETag, meta.SizeBytes)
				}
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

func buildClusterState(buildVer, nodeID, fedListenAddr string, hub *federation.Hub, pub *bundlePublisher) console.ClusterState {
	st := console.ClusterState{
		SchemaVersion: console.ClusterSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Build:         buildVer,
		NodeID:        nodeID,
		Federation: console.ClusterFederation{
			Enabled: false,
			NodeID:  nodeID,
			Peers:   []console.ClusterPeer{},
		},
	}
	if hub != nil {
		sum := hub.ClusterSummary()
		peers := make([]console.ClusterPeer, len(sum.Peers))
		for i, p := range sum.Peers {
			var lastSucc, lastFail string
			if !p.LastSuccess.IsZero() {
				lastSucc = p.LastSuccess.UTC().Format(time.RFC3339)
			}
			if !p.LastFailure.IsZero() {
				lastFail = p.LastFailure.UTC().Format(time.RFC3339)
			}
			peers[i] = console.ClusterPeer{
				URL:                 p.URL,
				Healthy:             p.Healthy,
				LastSuccess:         lastSucc,
				LastFailure:         lastFail,
				ConsecutiveFailures: p.ConsecutiveFailures,
				SuccessTotal:        p.SuccessTotal,
				FailureTotal:        p.FailureTotal,
			}
		}
		st.NodeID = sum.NodeID
		st.Federation = console.ClusterFederation{
			Enabled:          true,
			NodeID:           sum.NodeID,
			ListenAddr:       fedListenAddr,
			PeersConfigured:  sum.PeersConfigured,
			PeersHealthy:     sum.PeersHealthy,
			ActiveVerdicts:   sum.ActiveVerdicts,
			EnvelopesSent:    sum.EnvelopesSent,
			EnvelopesRecv:    sum.EnvelopesRecv,
			VerdictsSent:     sum.VerdictsSent,
			VerdictsIngested: sum.VerdictsIngested,
			AuthFailures:     sum.AuthFailures,
			ReplayRejected:   sum.ReplayRejected,
			LoopIgnored:      sum.LoopIgnored,
			PushErrors:       sum.PushErrors,
			Dropped:          sum.Dropped,
			Peers:            peers,
		}
	}
	if pub != nil {
		st.Bundle = pub.Snapshot()
	}
	return st
}

func safeWrapBundleErr(prefix string, err error, key []byte) error {
	if err == nil {
		return nil
	}
	if len(key) > 0 && strings.Contains(err.Error(), string(key)) {
		return fmt.Errorf("%s: %s", prefix, strings.ReplaceAll(err.Error(), string(key), "[REDACTED]"))
	}
	return fmt.Errorf("%s: %w", prefix, err)
}
