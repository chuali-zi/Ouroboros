// Command ouroboros runs the Ouroboros v3.3.0 active-defense decoy server and
// its isolated loopback-only observer console.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/redisdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/sshdecoy"
)

const version = "v3.3.0"

const usage = `Ouroboros / 衔尾蛇 — 面向自主进攻型 AI Agent 的主动防御循环蜜罐
  ouroboros serve [-listen 127.0.0.1:8080] [-console 127.0.0.1:8081] [-ssh-listen ""] [-redis-listen ""] [-pg-listen ""] [-dns-listen ""]
  ouroboros check [-scenario config/default.json]
  ouroboros demo [-out observation.html]
  ouroboros version
Use a subcommand with -h for flags. The observer console is always loopback-only.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "ouroboros:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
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
	webhookURL := flags.String("webhook", "", "async HTTP/HTTPS webhook alert URL")
	webhookSecret := flags.String("webhook-secret", "", "HMAC-SHA256 signing secret for X-Ouroboros-Signature-256 (never echoed)")

	var listen, ops, keyFile, sshListen, redisListen, pgListen, dnsListen string
	if cmd == "serve" {
		flags.StringVar(&listen, "listen", "127.0.0.1:8080", "decoy HTTP listen address (e.g. 0.0.0.0:8080, :8080, 127.0.0.1:8080)")
		flags.StringVar(&ops, "console", "127.0.0.1:8081", "observer console loopback address or off")
		flags.StringVar(&keyFile, "key-file", "", "read an owner-only (0600) bearer key file instead of generating a temporary key")
		flags.StringVar(&sshListen, "ssh-listen", "", "optional RFC 4253 SSH banner + HASSH decoy listen address (e.g. 0.0.0.0:2222, empty=off)")
		flags.StringVar(&redisListen, "redis-listen", "", "optional Redis RESP2/RESP3 decoy listen address (e.g. 0.0.0.0:6379, empty=off)")
		flags.StringVar(&pgListen, "pg-listen", "", "optional PostgreSQL v3.0 wire-protocol decoy listen address (e.g. 0.0.0.0:5432, empty=off)")
		flags.StringVar(&dnsListen, "dns-listen", "", "optional RFC 1035 UDP DNS OOB canary decoy listen address (e.g. 0.0.0.0:5353, empty=off)")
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
	if err := engine.ValidateWebhookURL(*webhookURL); err != nil {
		return err
	}

	fmt.Fprintf(out, "Ouroboros %s · %s (%s) · %s [%s] · %d services · %d tiers\n%s\n",
		version, w.Product(), w.Domain(), w.Version(), w.ID(), len(w.Services()), len(w.Tiers()), l)
	if cmd == "check" {
		return nil
	}

	var opts engine.Options
	opts.LogFormat = *logFormat
	opts.WebhookURL = *webhookURL
	opts.WebhookSecret = *webhookSecret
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
	if err != nil {
		if opts.LogCloser != nil {
			_ = opts.LogCloser.Close()
		}
		return err
	}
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

	endpoints := []server.Endpoint{{
		Listener:        public,
		Handler:         site.New(store),
		Connections:     128,
		StrictAuthority: false,
		WriteTimeout:    writeTimeout,
	}}

	observer := "off"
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
		front, err := console.New(store, launchURL, key, version)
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

	fmt.Fprintln(out, "Target:", targetURL)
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
	if dnsPC != nil {
		fmt.Fprintln(out, "DNS Decoy:", dnsPC.LocalAddr().String())
	}
	if l.EpochInterval > 0 {
		fmt.Fprintf(out, "Epoch MTD: interval=%s grace=%d\n", l.EpochInterval, l.EpochGrace)
	}
	if *logPath != "" {
		fmt.Fprintf(out, "Telemetry Log (%s): %s\n", strings.ToUpper(*logFormat), *logPath)
	}
	if *webhookURL != "" {
		if *webhookSecret != "" {
			fmt.Fprintln(out, "Alert Webhook:", *webhookURL, "(HMAC-SHA256 signed)")
		} else {
			fmt.Fprintln(out, "Alert Webhook:", *webhookURL)
		}
	}
	fmt.Fprintln(out, "Synthetic active-defense decoy only. SIGINT or SIGTERM to stop.")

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
