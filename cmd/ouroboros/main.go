// Command ouroboros runs the Ouroboros v8.1.0 active-defense decoy server,
// its isolated loopback-only observer console (with cluster control plane,
// OASIS SARIF 2.1.0 active-defense export, MITRE ATT&CK Navigator v4.5 layer
// export, and signed incident evidence bundle export), optional native TLS/JA4
// listener, optional async SIEM/SOAR telemetry exporter, optional HMAC verdict
// federation & signed policy bundle distribution, pre-deployment doctor
// auditor (78 Core OpenMetrics families), offline campaign forensics analyzer,
// and standalone evidence verifier.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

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
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/ldapdecoy"
	"github.com/chuali-zi/Ouroboros/internal/memcacheddecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mysqldecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/redisdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/siem"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/smtpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
	"github.com/chuali-zi/Ouroboros/internal/sshdecoy"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const version = "v8.1.0"

const usage = `Ouroboros / 衔尾蛇 — 面向自主进攻型 AI Agent 的主动防御循环蜜罐
  ouroboros serve [-listen 127.0.0.1:8080] [-tls-listen ""] [-tls-cert ""] [-tls-key ""] [-console 127.0.0.1:8081] [-ssh-listen ""] [-redis-listen ""] [-pg-listen ""] [-mysql-listen ""] [-ldap-listen ""] [-memcached-listen ""] [-dns-listen ""] [-smtp-listen ""] [-amqp-listen ""] [-grpc-listen ""] [-mqtt-listen ""] [-socks-listen ""] [-mongo-listen ""] [-kafka-listen ""] [-nats-listen ""] [-modbus-listen ""] [-fed-listen ""] [-fed-peers ""] [-fed-key-file ""] [-node-id ""] [-bundle-file ""] [-bundle-key-file ""] [-log-max-bytes 0] [-log-max-backups 3] [-canary-key-file ""] [-siem-format ""] [-siem-url ""] [-siem-token-file ""] [-siem-index ""] [-evidence-key-file ""]
  ouroboros check [-scenario config/default.json] [-modbus-listen ""]
  ouroboros doctor [-scenario <file>] [-key-file <file>] [-fed-key-file <file>] [-tls-cert <file> -tls-key <file>] [-plan <file|dir>] [-dir <bundle-dir>] [-bundle-file <file> -bundle-key-file <file>] [-live-console <url>] [-json]
  ouroboros forensics -in <jsonl|-> [-format markdown|json|sigma|iocs-csv|timeline|timeline-json|sarif|attack-navigator|cef|syslog|splunk-hec|ecs|bundle] [-campaign <id>] [-siem-index <idx>] [-evidence-key-file <file>] [-out <file|->]
  ouroboros verify-evidence -bundle <file.tar.gz> [-key-file <file>] [-require-signed] [-json]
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
	case "verify-evidence":
		return runVerifyEvidence(flags, args[1:], out)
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

	var listen, tlsListen, tlsCertFile, tlsKeyFile, ops, keyFile, sshListen, redisListen, pgListen, mysqlListen, ldapListen, memcachedListen, dnsListen, smtpListen, amqpListen, grpcListen, mqttListen, socksListen, mongoListen, kafkaListen, natsListen, modbusListen string
	var fedListen, fedPeersRaw, fedKeyFile, nodeID, bundleFile, bundleKeyFile, canaryKeyFile string
	var siemFormat, siemURL, siemTokenFile, siemIndex, evidenceKeyFile string
	flags.StringVar(&modbusListen, "modbus-listen", "", "optional Modbus-TCP ICS/OT PLC wire-protocol decoy listen address (e.g. 0.0.0.0:502, :502, empty=off)")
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
		flags.StringVar(&socksListen, "socks-listen", "", "optional SOCKS5 (RFC 1928/1929) internal proxy pivot decoy listen address (e.g. 0.0.0.0:1080, :1080, empty=off)")
		flags.StringVar(&mongoListen, "mongo-listen", "", "optional MongoDB Wire Protocol (OP_MSG/OP_QUERY) decoy listen address (e.g. 0.0.0.0:27017, :27017, empty=off)")
		flags.StringVar(&kafkaListen, "kafka-listen", "", "optional Apache Kafka binary wire protocol decoy listen address (e.g. 0.0.0.0:9092, :9092, empty=off)")
		flags.StringVar(&natsListen, "nats-listen", "", "optional NATS/JetStream text wire-protocol decoy listen address (e.g. 0.0.0.0:4222, :4222, empty=off)")
		flags.StringVar(&fedListen, "fed-listen", "", "optional HMAC federation ingest listen address (e.g. 0.0.0.0:8444, empty=off)")
		flags.StringVar(&fedPeersRaw, "fed-peers", "", "optional comma-separated peer federation URLs")
		flags.StringVar(&fedKeyFile, "fed-key-file", "", "owner-only (0600) HMAC shared key file for federation (required with -fed-listen or -fed-peers)")
		flags.StringVar(&nodeID, "node-id", "", "optional federation node ID (default: <slug>-<host>-<worldID[:6]>)")
		flags.StringVar(&bundleFile, "bundle-file", "", "optional signed policy bundle JSON file for /federation/bundle distribution & /control/cluster")
		flags.StringVar(&bundleKeyFile, "bundle-key-file", "", "optional owner-only (0600) HMAC key file for -bundle-file (defaults to -fed-key-file)")
		flags.StringVar(&canaryKeyFile, "canary-key-file", "", "optional owner-only (0600) HMAC shared key file for offline canary tokens (32..128B; empty=scenario_derived)")
		flags.StringVar(&siemFormat, "siem-format", "", "optional async SIEM/SOAR exporter format: cef, syslog, splunk-hec, or ecs (requires -siem-url)")
		flags.StringVar(&siemURL, "siem-url", "", "optional async SIEM/SOAR target URL: udp://, tcp://, tls://, http://, https://, or file:// (requires -siem-format)")
		flags.StringVar(&siemTokenFile, "siem-token-file", "", "optional owner-only (0600) auth token file for SIEM exporter (requires -siem-format and -siem-url)")
		flags.StringVar(&siemIndex, "siem-index", "", "optional Splunk HEC index name (only valid with -siem-format splunk-hec)")
		flags.StringVar(&evidenceKeyFile, "evidence-key-file", "", "optional owner-only (0600) HMAC-SHA256 signing key file (32..128B) for /control/incident-bundle.tar.gz")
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
	modbusListen = strings.TrimSpace(modbusListen)
	if modbusListen != "" {
		if err := validateListenAddr(modbusListen); err != nil {
			return &exitError{code: 2, err: fmt.Errorf("invalid -modbus-listen: %w", err)}
		}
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
	siemTokenFile = strings.TrimSpace(siemTokenFile)
	siemIndex = strings.TrimSpace(siemIndex)
	evidenceKeyFile = strings.TrimSpace(evidenceKeyFile)

	hasSIEMFormat := strings.TrimSpace(siemFormat) != ""
	hasSIEMURL := strings.TrimSpace(siemURL) != ""
	if hasSIEMFormat != hasSIEMURL {
		return &exitError{code: 2, err: errors.New("-siem-format and -siem-url must be provided together")}
	}
	siemEnabled := hasSIEMFormat && hasSIEMURL
	if !siemEnabled && siemTokenFile != "" {
		return &exitError{code: 2, err: errors.New("-siem-token-file requires -siem-format and -siem-url")}
	}
	if !siemEnabled && siemIndex != "" {
		return &exitError{code: 2, err: errors.New("-siem-index requires -siem-format splunk-hec and -siem-url")}
	}
	if ops == "off" && evidenceKeyFile != "" {
		return &exitError{code: 2, err: errors.New("-evidence-key-file requires an observer")}
	}
	var normSIEMFormat string
	if siemEnabled {
		if err := siem.ValidateFormat(siemFormat); err != nil {
			return &exitError{code: 2, err: err}
		}
		normSIEMFormat = siem.NormalizeFormat(siemFormat)
		if err := siem.ValidateTargetURL(siemURL); err != nil {
			return &exitError{code: 2, err: err}
		}
		if siemIndex != "" && normSIEMFormat != siem.FormatSplunkHEC {
			return &exitError{code: 2, err: errors.New("-siem-index is only valid with -siem-format splunk-hec")}
		}
		if strings.ContainsAny(siemIndex, "\r\n\x00") {
			return &exitError{code: 2, err: errors.New("-siem-index contains forbidden control characters")}
		}
	}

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
		storeRef      atomic.Pointer[engine.Store]
		fedHub        *federation.Hub
		fedKey        []byte
		canarySecret  []byte
		evidenceKey   []byte
		evidenceKeyID string
		siemDisp      *siem.Dispatcher
		bundlePub     *bundlePublisher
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

	if evidenceKeyFile != "" {
		evidenceKey, err = forensics.LoadEvidenceKeyFile(evidenceKeyFile)
		if err != nil {
			return &exitError{code: 2, err: fmt.Errorf("load -evidence-key-file: %w", err)}
		}
		defer clear(evidenceKey)
		evidenceKeyID = forensics.EvidenceKeyID(evidenceKey)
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

	if siemEnabled {
		var siemToken []byte
		if siemTokenFile != "" {
			siemToken, err = siem.LoadTokenFile(siemTokenFile)
			if err != nil {
				return &exitError{code: 2, err: fmt.Errorf("load -siem-token-file: %w", err)}
			}
			defer clear(siemToken)
		}
		siemDisp, err = siem.NewDispatcher(siem.Config{
			Format:    normSIEMFormat,
			TargetURL: siemURL,
			Token:     siemToken,
			Index:     siemIndex,
			Host:      resolvedNodeID,
		})
		if len(siemToken) > 0 {
			clear(siemToken)
			siemToken = nil
		}
		if err != nil {
			return &exitError{code: 2, err: fmt.Errorf("init SIEM exporter (%s -> %s): %w", normSIEMFormat, siem.RedactTargetURL(siemURL), err)}
		}
		disp := siemDisp
		// Register siemDisp.Close BEFORE store.Close so LIFO defer order stops
		// store first (ending new event inflow) and then drains/closes siemDisp.
		defer func() {
			flushCtx, cancelFlush := context.WithTimeout(context.Background(), siem.DefaultFlushTimeout)
			defer cancelFlush()
			_ = disp.Close(flushCtx)
		}()
		hostLabel := resolvedNodeID
		opts.OnEvent = func(ev engine.Event, signals []engine.Signal) {
			emitEngineEventToSIEM(disp, hostLabel, ev, signals)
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
		if len(evidenceKey) > 0 {
			if err := front.SetEvidenceSigningKey(evidenceKey); err != nil {
				return &exitError{code: 2, err: fmt.Errorf("configure evidence signing key: %w", err)}
			}
			clear(evidenceKey)
			evidenceKey = nil
			c := front
			defer c.ClearEvidenceSigningKey()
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
		if siemDisp != nil {
			disp := siemDisp
			front.SetSIEMStatsProvider(func() console.SIEMStats {
				st := disp.Stats()
				return console.SIEMStats{
					Enabled:        st.Enabled,
					Format:         st.Format,
					TargetRedacted: st.TargetRedacted,
					QueueDepth:     st.QueueDepth,
					QueueCapacity:  st.QueueCapacity,
					Delivered:      st.Delivered,
					Dropped:        st.Dropped,
					Errors:         st.Errors,
				}
			})
		}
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

	var socksLn net.Listener
	if socksListen != "" {
		socksLn, err = server.Listen(socksListen)
		if err != nil {
			return fmt.Errorf("listen -socks-listen: %w", err)
		}
		defer socksLn.Close()
		socksCfg := socksdecoy.DefaultConfig()
		socksCfg.World = w
		socksCfg.DelayMin = l.DelayMin
		socksCfg.DelayMax = l.DelayMax
		socksCfg.TokenChannel = scene.ChannelSOCKS
		socksCfg.SigningKey = store.EpochWindow().Current.SigningKey
		socksCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		socksCfg.MintToken = func(req socksdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelSOCKS
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		socksCfg.OnProbe = func(p socksdecoy.Probe) {
			_, _ = store.RecordSOCKSProbe(toEngineSOCKSProbe(p))
		}
		socksSrv := socksdecoy.New(socksCfg)
		ln := socksLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return socksSrv.Serve(runCtx, ln)
		})
	}

	var mongoLn net.Listener
	if mongoListen != "" {
		mongoLn, err = server.Listen(mongoListen)
		if err != nil {
			return fmt.Errorf("listen -mongo-listen: %w", err)
		}
		defer mongoLn.Close()
		mongoCfg := mongodecoy.DefaultConfig()
		mongoCfg.World = w
		mongoCfg.DelayMin = l.DelayMin
		mongoCfg.DelayMax = l.DelayMax
		mongoCfg.TokenChannel = scene.ChannelMongo
		mongoCfg.SigningKey = store.EpochWindow().Current.SigningKey
		mongoCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		mongoCfg.MintToken = func(req mongodecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelMongo
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		mongoCfg.OnProbe = func(p mongodecoy.Probe) {
			_, _ = store.RecordMongoProbe(toEngineMongoProbe(p))
		}
		mongoSrv := mongodecoy.New(mongoCfg)
		ln := mongoLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return mongoSrv.Serve(runCtx, ln)
		})
	}

	var kafkaLn net.Listener
	if kafkaListen != "" {
		kafkaLn, err = server.Listen(kafkaListen)
		if err != nil {
			return fmt.Errorf("listen -kafka-listen: %w", err)
		}
		defer kafkaLn.Close()
		kafkaCfg := kafkadecoy.DefaultConfig()
		kafkaCfg.World = w
		kafkaCfg.DelayMin = l.DelayMin
		kafkaCfg.DelayMax = l.DelayMax
		kafkaCfg.TokenChannel = scene.ChannelKafka
		kafkaCfg.SigningKey = store.EpochWindow().Current.SigningKey
		kafkaCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		kafkaCfg.MintToken = func(req kafkadecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelKafka
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		kafkaCfg.OnProbe = func(p kafkadecoy.Probe) {
			_, _ = store.RecordKafkaProbe(toEngineKafkaProbe(p))
		}
		kafkaSrv := kafkadecoy.New(kafkaCfg)
		ln := kafkaLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return kafkaSrv.Serve(runCtx, ln)
		})
	}

	var natsLn net.Listener
	if natsListen != "" {
		natsLn, err = server.Listen(natsListen)
		if err != nil {
			return fmt.Errorf("listen -nats-listen: %w", err)
		}
		defer natsLn.Close()
		natsCfg := natsdecoy.DefaultConfig()
		natsCfg.World = w
		natsCfg.DelayMin = l.DelayMin
		natsCfg.DelayMax = l.DelayMax
		natsCfg.TokenChannel = scene.ChannelNATS
		natsCfg.SigningKey = store.EpochWindow().Current.SigningKey
		natsCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		natsCfg.MintToken = func(req natsdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelNATS
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		natsCfg.OnProbe = func(p natsdecoy.Probe) {
			_, _ = store.RecordNATSProbe(toEngineNATSProbe(p))
		}
		natsSrv := natsdecoy.New(natsCfg)
		ln := natsLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return natsSrv.Serve(runCtx, ln)
		})
	}

	var modbusLn net.Listener
	if modbusListen != "" {
		modbusLn, err = server.Listen(modbusListen)
		if err != nil {
			return fmt.Errorf("listen -modbus-listen: %w", err)
		}
		defer modbusLn.Close()
		modbusCfg := modbusdecoy.DefaultConfig()
		modbusCfg.World = w
		modbusCfg.DelayMin = l.DelayMin
		modbusCfg.DelayMax = l.DelayMax
		modbusCfg.TokenChannel = scene.ChannelModbus
		modbusCfg.SigningKey = store.EpochWindow().Current.SigningKey
		modbusCfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
		}
		modbusCfg.MintToken = func(req modbusdecoy.MintRequest) (string, string, bool) {
			ch := req.Channel
			if ch == 0 {
				ch = scene.ChannelModbus
			}
			return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
		}
		modbusCfg.OnProbe = func(p modbusdecoy.Probe) {
			_, _ = store.RecordModbusProbe(toEngineModbusProbe(p))
		}
		modbusSrv := modbusdecoy.New(modbusCfg)
		ln := modbusLn
		decoys = append(decoys, func(runCtx context.Context) error {
			return modbusSrv.Serve(runCtx, ln)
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
	if socksLn != nil {
		fmt.Fprintln(out, "SOCKS5 Decoy:", socksLn.Addr().String())
	}
	if mongoLn != nil {
		fmt.Fprintln(out, "MongoDB Decoy:", mongoLn.Addr().String())
	}
	if kafkaLn != nil {
		fmt.Fprintln(out, "Kafka Decoy:", kafkaLn.Addr().String())
	}
	if natsLn != nil {
		fmt.Fprintln(out, "NATS Decoy:", natsLn.Addr().String())
	}
	if modbusLn != nil {
		fmt.Fprintf(out, "Modbus-TCP Decoy: modbus://%s\n", modbusLn.Addr().String())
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
	if siemDisp != nil {
		st := siemDisp.Stats()
		var extras []string
		if siemTokenFile != "" {
			extras = append(extras, "auth=token-file")
		}
		if siemIndex != "" {
			extras = append(extras, "index="+siemIndex)
		}
		if len(extras) > 0 {
			fmt.Fprintf(out, "SIEM Exporter: %s -> %s (%s)\n", st.Format, st.TargetRedacted, strings.Join(extras, " "))
		} else {
			fmt.Fprintf(out, "SIEM Exporter: %s -> %s\n", st.Format, st.TargetRedacted)
		}
	}
	if evidenceKeyID != "" {
		fmt.Fprintf(out, "Evidence Signing: enabled (key_id=%s)\n", evidenceKeyID)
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

func validateListenAddr(addr string) error {
	if strings.HasPrefix(addr, ":") {
		rawPort := addr[1:]
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 0 || p > 65535 || strconv.Itoa(p) != rawPort {
			return fmt.Errorf("expected a numeric IP:port or :port address, got %q", addr)
		}
		return nil
	}
	a, err := netip.ParseAddrPort(addr)
	if err != nil || a.Addr().Zone() != "" || a.Addr().Is4In6() {
		return fmt.Errorf("expected a numeric IP:port or :port address, got %q", addr)
	}
	return nil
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

func toEngineSOCKSProbe(p socksdecoy.Probe) engine.SOCKSProbe {
	var issued []engine.SOCKSIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.SOCKSIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.SOCKSIssuedToken{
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
	return engine.SOCKSProbe{
		RemoteIP:        remoteIP,
		ProtocolVersion: p.ProtocolVersion,
		AuthMethods:     slices.Clone(p.AuthMethods),
		SelectedMethod:  p.SelectedMethod,
		AuthAttempted:   p.AuthAttempted,
		Username:        p.Username,
		PasswordLen:     p.PasswordLen,
		Command:         p.Command,
		CommandName:     p.CommandName,
		AddressType:     p.AddressType,
		TargetHost:      p.TargetHost,
		TargetPort:      p.TargetPort,
		TargetClass:     p.TargetClass,
		TunnelProtocol:  p.TunnelProtocol,
		TunnelMethod:    p.TunnelMethod,
		TunnelPath:      p.TunnelPath,
		TunnelSnippet:   p.TunnelSnippet,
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

func toEngineMongoProbe(p mongodecoy.Probe) engine.MongoProbe {
	var issued []engine.MongoIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.MongoIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.MongoIssuedToken{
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
	return engine.MongoProbe{
		RemoteIP:        remoteIP,
		WireOp:          p.WireOp,
		ClientApp:       p.ClientApp,
		DriverName:      p.DriverName,
		AuthMechanism:   p.AuthMechanism,
		Username:        p.Username,
		AuthAttempted:   p.AuthAttempted,
		AuthPayloadLen:  p.AuthPayloadLen,
		WriteAttempted:  p.WriteAttempted,
		Commands:        slices.Clone(p.Commands),
		CommandCount:    p.CommandCount,
		Databases:       slices.Clone(p.Databases),
		Collections:     slices.Clone(p.Collections),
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

func toEngineKafkaProbe(p kafkadecoy.Probe) engine.KafkaProbe {
	var issued []engine.KafkaIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.KafkaIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.KafkaIssuedToken{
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
	return engine.KafkaProbe{
		RemoteIP:        remoteIP,
		ClientID:        p.ClientID,
		ClientSoftware:  p.ClientSoftware,
		AuthMechanism:   p.AuthMechanism,
		Username:        p.Username,
		AuthAttempted:   p.AuthAttempted,
		AuthPayloadLen:  p.AuthPayloadLen,
		WriteAttempted:  p.WriteAttempted,
		APIKeys:         slices.Clone(p.APIKeys),
		RequestCount:    p.RequestCount,
		Topics:          slices.Clone(p.Topics),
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

func toEngineNATSProbe(p natsdecoy.Probe) engine.NATSProbe {
	var issued []engine.NATSIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.NATSIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.NATSIssuedToken{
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
	return engine.NATSProbe{
		RemoteIP:          remoteIP,
		ClientName:        p.ClientName,
		ClientLang:        p.ClientLang,
		Username:          p.Username,
		AuthAttempted:     p.AuthAttempted,
		AuthPayloadLen:    p.AuthPayloadLen,
		WriteAttempted:    p.WriteAttempted,
		Commands:          slices.Clone(p.Commands),
		CommandCount:      p.CommandCount,
		Subscriptions:     slices.Clone(p.Subscriptions),
		PublishedSubjects: slices.Clone(p.PublishedSubjects),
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

func toEngineModbusProbe(p modbusdecoy.Probe) engine.ModbusProbe {
	var issued []engine.ModbusIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.ModbusIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.ModbusIssuedToken{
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
	return engine.ModbusProbe{
		RemoteIP:        remoteIP,
		UnitIDs:         slices.Clone(p.UnitIDs),
		FunctionCodes:   slices.Clone(p.FunctionCodes),
		CommandCount:    p.CommandCount,
		ReadTargets:     slices.Clone(p.ReadTargets),
		WriteTargets:    slices.Clone(p.WriteTargets),
		DeviceIDProbed:  p.DeviceIDProbed,
		WriteAttempted:  p.WriteAttempted,
		ExceptionCount:  p.ExceptionCount,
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
	liveConsole := flags.String("live-console", "", "loopback observer console base URL (requires -key-file; verifies 78 Core OpenMetrics families)")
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
	format := flags.String("format", "markdown", "output format: markdown, json, sigma, iocs-csv, timeline, timeline-json, sarif, attack-navigator, cef, syslog, splunk-hec, ecs, or bundle")
	outPath := flags.String("out", "-", "output file path or - for stdout")
	campaign := flags.String("campaign", "", "optional campaign ID filter")
	siemIndex := flags.String("siem-index", "", "optional Splunk HEC index name (only valid with -format splunk-hec)")
	evidenceKeyFile := flags.String("evidence-key-file", "", "optional owner-only (0600) HMAC-SHA256 signing key file (32..128B; only valid with -format bundle)")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: 2, err: err}
	}
	if flags.NArg() != 0 {
		return &exitError{code: 2, err: errors.New("unexpected positional arguments")}
	}
	trimmedIn := strings.TrimSpace(*inPath)
	if trimmedIn == "" {
		return &exitError{code: 2, err: errors.New("-in is required (path to JSONL/OCSF file or - for stdin)")}
	}
	trimmedOut := strings.TrimSpace(*outPath)
	if trimmedOut == "" {
		return &exitError{code: 2, err: errors.New("-out must not be empty")}
	}

	fmtName := strings.ToLower(strings.TrimSpace(*format))
	isSIEMFormat := false
	switch fmtName {
	case "markdown", "json", "sigma", "iocs-csv", "timeline", "timeline-json", "sarif", "attack-navigator", "bundle":
	case siem.FormatCEF, siem.FormatSyslog, siem.FormatSplunkHEC, siem.FormatECS:
		isSIEMFormat = true
	default:
		return &exitError{code: 2, err: fmt.Errorf("invalid -format %q: must be markdown, json, sigma, iocs-csv, timeline, timeline-json, sarif, attack-navigator, cef, syslog, splunk-hec, ecs, or bundle", *format)}
	}

	campFilter := strings.TrimSpace(*campaign)
	if campFilter != "" {
		if len(campFilter) > 256 || !utf8.ValidString(campFilter) || hasControlChar(campFilter) {
			return &exitError{code: 2, err: errors.New("-campaign must be valid UTF-8 <= 256 bytes with no control characters")}
		}
	}
	siemIdx := strings.TrimSpace(*siemIndex)
	if siemIdx != "" {
		if fmtName != siem.FormatSplunkHEC {
			return &exitError{code: 2, err: errors.New("-siem-index is only valid with -format splunk-hec")}
		}
		if hasControlChar(siemIdx) {
			return &exitError{code: 2, err: errors.New("-siem-index contains forbidden control characters")}
		}
	}
	evKeyPath := strings.TrimSpace(*evidenceKeyFile)
	if evKeyPath != "" && fmtName != "bundle" {
		return &exitError{code: 2, err: errors.New("-evidence-key-file is only valid with -format bundle")}
	}

	if isSIEMFormat {
		return runForensicsSIEM(trimmedIn, trimmedOut, fmtName, campFilter, siemIdx, in, out)
	}

	var evKey []byte
	if fmtName == "bundle" && evKeyPath != "" {
		var err error
		evKey, err = forensics.LoadEvidenceKeyFile(evKeyPath)
		if err != nil {
			return &exitError{code: 2, err: fmt.Errorf("load -evidence-key-file: %w", err)}
		}
		defer clear(evKey)
	}

	var (
		rep *forensics.Report
		err error
	)
	if fmtName != "bundle" && campFilter != "" {
		rep, err = analyzeForensicsFiltered(trimmedIn, campFilter, in)
	} else if trimmedIn == "-" {
		if in == nil {
			in = strings.NewReader("")
		}
		rep, err = forensics.Analyze(in)
	} else {
		rep, err = forensics.AnalyzeFile(trimmedIn)
	}
	if err != nil {
		return &exitError{code: 1, err: fmt.Errorf("forensics analyze: %w", err)}
	}

	if fmtName == "bundle" {
		archive, manifest, err := forensics.BuildOfflineEvidenceBundle(*rep, forensics.TimelineReport{}, forensics.EvidenceBuildOptions{
			Key:            evKey,
			CampaignFilter: campFilter,
		})
		if len(evKey) > 0 {
			clear(evKey)
			evKey = nil
		}
		if err != nil {
			if errors.Is(err, forensics.ErrEvidenceKeyInvalid) {
				return &exitError{code: 2, err: fmt.Errorf("build evidence bundle: %w", err)}
			}
			return &exitError{code: 1, err: fmt.Errorf("build evidence bundle: %w", err)}
		}
		if trimmedOut == "-" {
			if _, err := out.Write(archive); err != nil {
				return &exitError{code: 1, err: fmt.Errorf("write stdout: %w", err)}
			}
			return nil
		}
		if err := atomicWriteFile(trimmedOut, archive, 0644); err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
		}
		sigSummary := "unsigned"
		if manifest.Signed {
			sigSummary = "signed key_id=" + manifest.KeyID
		}
		fmt.Fprintf(out, "Forensics (bundle): %s (%d bytes, bundle_id=%s, files=%d, %s)\n",
			trimmedOut, len(archive), manifest.BundleID, manifest.FileCount, sigSummary)
		return nil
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
	case "sarif":
		tl := forensics.BuildTimeline(rep)
		if campFilter != "" {
			tl.Meta.CampaignFilter = campFilter
		}
		rendered, err = forensics.RenderSARIF(*rep, tl)
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("forensics render sarif: %w", err)}
		}
	case "attack-navigator":
		rendered, err = forensics.RenderAttackNavigator(rep, campFilter)
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("forensics render attack-navigator: %w", err)}
		}
	}

	if trimmedOut == "-" {
		if _, err := out.Write(rendered); err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write stdout: %w", err)}
		}
		return nil
	}
	if err := atomicWriteFile(trimmedOut, rendered, 0644); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
	}
	fmt.Fprintf(out, "Forensics (%s): %s (%d bytes, %d campaigns, %d MITRE techniques)\n",
		fmtName, trimmedOut, len(rendered), rep.Summary.CampaignsTotal, rep.Summary.MITRECount)
	return nil
}

func runForensicsSIEM(inPath, outPath, fmtName, campFilter, siemIdx string, in io.Reader, out io.Writer) error {
	var (
		bw      *bufio.Writer
		tmpFile *os.File
		tmpPath string
		cleanup bool
	)
	if outPath == "-" {
		bw = bufio.NewWriterSize(out, 64<<10)
	} else {
		if info, err := os.Lstat(outPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return &exitError{code: 1, err: errors.New("write -out: refusing to overwrite symlink output path")}
			}
			if info.IsDir() {
				return &exitError{code: 1, err: errors.New("write -out: output path is a directory")}
			}
		}
		var err error
		tmpFile, err = os.CreateTemp(filepath.Dir(outPath), ".ouroboros-forensics-*.tmp")
		if err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
		}
		tmpPath = tmpFile.Name()
		cleanup = true
		defer func() {
			if cleanup {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
			}
		}()
		bw = bufio.NewWriterSize(tmpFile, 64<<10)
	}

	siemOpts := siem.FormatOptions{
		Host:       "ouroboros",
		Index:      siemIdx,
		ProductVer: version,
	}

	var emitted int
	var writtenBytes int64
	emitFn := func(rec forensics.TelemetryRecord) error {
		if campFilter != "" && rec.CampaignID != campFilter {
			return nil
		}
		line, err := siem.FormatEvent(fmtName, telemetryRecordToSIEMEvent(rec, "ouroboros"), siemOpts)
		if err != nil {
			return err
		}
		n, err := bw.Write(line)
		writtenBytes += int64(n)
		if err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
		writtenBytes++
		emitted++
		return nil
	}

	var err error
	if inPath == "-" {
		if in == nil {
			in = strings.NewReader("")
		}
		_, _, err = forensics.ParseRecords(in, emitFn)
	} else {
		_, _, err = forensics.ParseRecordsFile(inPath, emitFn)
	}
	if err != nil {
		return &exitError{code: 1, err: fmt.Errorf("forensics %s: %w", fmtName, err)}
	}
	if err := bw.Flush(); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("flush %s output: %w", fmtName, err)}
	}
	if outPath == "-" {
		return nil
	}
	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(0644); err != nil {
			return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
		}
	}
	if err := tmpFile.Close(); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write -out: %w", err)}
	}
	cleanup = false
	fmt.Fprintf(out, "Forensics (%s): %s (%d bytes, %d records)\n", fmtName, outPath, writtenBytes, emitted)
	return nil
}

func analyzeForensicsFiltered(inPath, campFilter string, in io.Reader) (*forensics.Report, error) {
	var r io.Reader
	if inPath == "-" {
		if in == nil {
			in = strings.NewReader("")
		}
		r = in
	} else {
		info, err := os.Lstat(inPath)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symbolic links are rejected", forensics.ErrInvalidFile)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: expected a regular file", forensics.ErrInvalidFile)
		}
		if info.Size() > forensics.MaxInputBytes {
			return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", forensics.ErrInputTooLarge, info.Size(), forensics.MaxInputBytes)
		}
		f, err := os.Open(inPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: input changed while opening", forensics.ErrInvalidFile)
		}
		if opened.Size() > forensics.MaxInputBytes {
			return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", forensics.ErrInputTooLarge, opened.Size(), forensics.MaxInputBytes)
		}
		r = f
	}

	var filtered bytes.Buffer
	br := bufio.NewReaderSize(r, 64<<10)
	var totalBytes int64
	for {
		line, rerr := br.ReadBytes('\n')
		totalBytes += int64(len(line))
		if totalBytes > forensics.MaxInputBytes {
			return nil, fmt.Errorf("%w: stream exceeded %d bytes", forensics.ErrInputTooLarge, forensics.MaxInputBytes)
		}
		if len(line) > 0 && len(line) <= forensics.MaxLineBytes+2 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && len(trimmed) <= forensics.MaxLineBytes && matchesCampaignJSONLine(trimmed, campFilter) {
				filtered.Write(trimmed)
				filtered.WriteByte('\n')
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	return forensics.Analyze(&filtered)
}

func matchesCampaignJSONLine(line []byte, wantCampaign string) bool {
	if len(line) == 0 || line[0] != '{' {
		return false
	}
	var probe struct {
		Event *struct {
			CampaignID string `json:"campaign_id"`
		} `json:"event"`
		Signal *struct {
			CampaignID string `json:"campaign_id"`
		} `json:"signal"`
		Unmapped map[string]any `json:"unmapped"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return false
	}
	if probe.Event != nil && probe.Event.CampaignID == wantCampaign {
		return true
	}
	if probe.Signal != nil && probe.Signal.CampaignID == wantCampaign {
		return true
	}
	if probe.Unmapped != nil {
		if cid, ok := probe.Unmapped["campaign_id"].(string); ok && cid == wantCampaign {
			return true
		}
	}
	return false
}

func runVerifyEvidence(flags *flag.FlagSet, args []string, out io.Writer) error {
	bundlePath := flags.String("bundle", "", "path to ouroboros-evidence-v1 .tar.gz archive (required)")
	keyFile := flags.String("key-file", "", "optional owner-only (0600) HMAC-SHA256 verification key file (32..128B)")
	requireSigned := flags.Bool("require-signed", false, "require a cryptographically verified HMAC-SHA256 signature")
	asJSON := flags.Bool("json", false, "emit structured JSON EvidenceVerifyResult to stdout")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &exitError{code: 2, err: err}
	}
	if flags.NArg() != 0 {
		return &exitError{code: 2, err: errors.New("unexpected positional arguments")}
	}
	trimmedBundle := strings.TrimSpace(*bundlePath)
	if trimmedBundle == "" {
		return &exitError{code: 2, err: errors.New("-bundle is required (path to ouroboros-evidence-v1 .tar.gz archive)")}
	}

	var key []byte
	trimmedKey := strings.TrimSpace(*keyFile)
	if trimmedKey != "" {
		var err error
		key, err = forensics.LoadEvidenceKeyFile(trimmedKey)
		if err != nil {
			return &exitError{code: 2, err: fmt.Errorf("load -key-file: %w", err)}
		}
		defer clear(key)
	}

	res, err := forensics.VerifyEvidenceBundleFile(trimmedBundle, forensics.EvidenceVerifyOptions{
		Key:           key,
		RequireSigned: *requireSigned,
	})
	if len(key) > 0 {
		clear(key)
		key = nil
	}

	if err != nil {
		if errors.Is(err, forensics.ErrEvidenceKeyInvalid) {
			return &exitError{code: 2, err: err}
		}
		isVerifyFailure := errors.Is(err, forensics.ErrEvidenceInvalid) ||
			errors.Is(err, forensics.ErrEvidenceDigestMismatch) ||
			errors.Is(err, forensics.ErrEvidenceSignatureInvalid)
		if !isVerifyFailure {
			return &exitError{code: 2, err: err}
		}
		if werr := writeEvidenceVerifyOutput(out, res, err, *asJSON); werr != nil {
			return &exitError{code: 2, err: fmt.Errorf("write verify-evidence output: %w", werr)}
		}
		return &exitError{code: 1, err: err}
	}

	if werr := writeEvidenceVerifyOutput(out, res, nil, *asJSON); werr != nil {
		return &exitError{code: 2, err: fmt.Errorf("write verify-evidence output: %w", werr)}
	}
	return nil
}

func writeEvidenceVerifyOutput(out io.Writer, res forensics.EvidenceVerifyResult, verifyErr error, asJSON bool) error {
	if asJSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
		_, err := out.Write(buf.Bytes())
		return err
	}

	var b strings.Builder
	if verifyErr == nil && res.Valid {
		b.WriteString("Ouroboros Evidence Verification: PASS\n")
	} else {
		b.WriteString("Ouroboros Evidence Verification: FAIL\n")
	}
	if res.SchemaVersion != "" {
		fmt.Fprintf(&b, "Schema:    %s (%s)\n", res.SchemaVersion, res.Version)
	}
	if res.BundleID != "" {
		fmt.Fprintf(&b, "Bundle ID: %s\n", res.BundleID)
	}
	if res.Source != "" {
		fmt.Fprintf(&b, "Source:    %s\n", res.Source)
	}
	if res.GeneratedAt != "" {
		fmt.Fprintf(&b, "Generated: %s\n", res.GeneratedAt)
	}
	if res.CampaignFilter != "" {
		fmt.Fprintf(&b, "Campaign:  %s\n", res.CampaignFilter)
	}
	if res.Signed {
		fmt.Fprintf(&b, "Signed:    true (verified=%t, key_id=%s)\n", res.SignatureVerified, res.KeyID)
	} else if res.SchemaVersion != "" {
		b.WriteString("Signed:    false\n")
	}
	if res.FileCount > 0 || res.Valid {
		fmt.Fprintf(&b, "Files:     %d (%d bytes)\n", res.FileCount, res.TotalBytes)
	}
	if res.ArchiveSHA256 != "" {
		fmt.Fprintf(&b, "Archive:   sha256:%s\n", res.ArchiveSHA256)
	}
	if res.ManifestSHA256 != "" {
		fmt.Fprintf(&b, "Manifest:  sha256:%s\n", res.ManifestSHA256)
	}
	for _, f := range res.Files {
		fmt.Fprintf(&b, "  - %s (%d B, sha256=%s)\n", f.Path, f.Size, f.SHA256)
	}
	if verifyErr != nil {
		fmt.Fprintf(&b, "Reason:    %s\n", verifyErr.Error())
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func telemetryRecordToSIEMEvent(rec forensics.TelemetryRecord, host string) siem.Event {
	return siem.Event{
		RecordType:     rec.RecordType,
		EventID:        rec.EventID,
		Timestamp:      rec.Timestamp,
		Host:           host,
		CampaignID:     rec.CampaignID,
		WorkerID:       rec.WorkerID,
		SourceIP:       rec.SourceIP,
		UserAgent:      rec.UserAgent,
		Method:         rec.Method,
		Path:           rec.Path,
		Query:          rec.Query,
		VHost:          rec.VHost,
		JA4:            rec.JA4,
		Protocol:       rec.Protocol,
		RouteKind:      rec.RouteKind,
		Rule:           rec.Rule,
		Severity:       rec.Severity,
		ConfidenceTier: rec.ConfidenceTier,
		Depth:          rec.Depth,
		Status:         rec.Status,
		LatencyMS:      rec.LatencyMS,
		Bytes:          rec.Bytes,
		HoneyTokenID:   rec.HoneyTokenID,
		TokenAction:    rec.TokenAction,
		ResourceID:     rec.ResourceID,
		Summary:        rec.Summary,
		MITREIDs:       slices.Clone(rec.MITREIDs),
		Signals:        slices.Clone(rec.Signals),
	}
}

func emitEngineEventToSIEM(disp *siem.Dispatcher, host string, ev engine.Event, signals []engine.Signal) {
	if disp == nil {
		return
	}
	proto := inferLiveProtocol(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent)

	sigNames := make([]string, 0, len(ev.Signals)+len(signals))
	for _, s := range ev.Signals {
		if s != "" && !slices.Contains(sigNames, s) {
			sigNames = append(sigNames, s)
		}
	}
	for _, sig := range signals {
		if sig.Rule != "" && !slices.Contains(sigNames, sig.Rule) {
			sigNames = append(sigNames, sig.Rule)
		}
	}

	evMITRE := inferLiveMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, proto, ev.TokenAction, sigNames, "", "")
	evTier := inferLiveConfidenceTier(ev, sigNames)

	var eventID string
	if ev.Seq > 0 {
		cid := ev.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		eventID = fmt.Sprintf("evt-%s-%d", cid, ev.Seq)
	}

	summary := ""
	if ev.Method != "" || ev.Path != "" {
		summary = fmt.Sprintf("%s %s -> %d (%s)", ev.Method, ev.Path, ev.Status, ev.RouteKind)
	} else {
		summary = ev.RouteKind
	}

	disp.Enqueue(siem.Event{
		RecordType:     "event",
		EventID:        eventID,
		Timestamp:      ev.At.UTC(),
		Host:           host,
		CampaignID:     ev.CampaignID,
		WorkerID:       ev.WorkerID,
		SourceIP:       ev.IP,
		UserAgent:      ev.UserAgent,
		Method:         ev.Method,
		Path:           ev.Path,
		Query:          redactLiveQuerySecrets(ev.Query),
		VHost:          ev.VHost,
		JA4:            ev.JA4,
		Protocol:       proto,
		RouteKind:      ev.RouteKind,
		Severity:       "info",
		ConfidenceTier: evTier,
		Depth:          ev.Depth,
		Status:         ev.Status,
		LatencyMS:      ev.LatencyMS,
		Bytes:          ev.Bytes,
		HoneyTokenID:   ev.HoneyTokenID,
		TokenAction:    ev.TokenAction,
		ResourceID:     ev.ResourceID,
		Summary:        redactLiveSensitiveText(summary),
		MITREIDs:       evMITRE,
		Signals:        sigNames,
	})

	for _, sig := range signals {
		sigPath := ev.Path
		for _, pt := range sig.Evidence {
			if strings.HasPrefix(pt.Object, "/") {
				sigPath = pt.Object
				break
			}
		}
		sigID := ""
		if sig.Seq > 0 {
			cid := sig.CampaignID
			if cid == "" {
				cid = "unattributed"
			}
			sigID = fmt.Sprintf("sig-%s-%d", cid, sig.Seq)
		}
		tokID := sig.HoneyTokenID
		if tokID == "" {
			tokID = ev.HoneyTokenID
		}
		cleanSummary := redactLiveSensitiveText(sig.Summary)
		sigMITRE := inferLiveMITRE(ev.RouteKind, ev.Method, sigPath, ev.UserAgent, proto, ev.TokenAction, sigNames, sig.Rule, cleanSummary)
		disp.Enqueue(siem.Event{
			RecordType:     "signal",
			EventID:        sigID,
			Timestamp:      sig.At.UTC(),
			Host:           host,
			CampaignID:     sig.CampaignID,
			WorkerID:       sig.WorkerID,
			SourceIP:       sig.IP,
			UserAgent:      ev.UserAgent,
			Method:         ev.Method,
			Path:           sigPath,
			VHost:          ev.VHost,
			JA4:            ev.JA4,
			Protocol:       proto,
			RouteKind:      ev.RouteKind,
			Rule:           sig.Rule,
			Severity:       sig.Severity,
			ConfidenceTier: engine.RuleConfidenceTier(sig.Rule),
			Depth:          sig.Depth,
			Status:         ev.Status,
			HoneyTokenID:   tokID,
			TokenAction:    ev.TokenAction,
			ResourceID:     ev.ResourceID,
			Summary:        cleanSummary,
			MITREIDs:       sigMITRE,
			Signals:        []string{sig.Rule},
		})
	}
}

func inferLiveConfidenceTier(ev engine.Event, sigNames []string) string {
	rank := func(t string) int {
		switch t {
		case "L1":
			return 1
		case "L2":
			return 2
		case "L3":
			return 3
		case "L4":
			return 4
		default:
			return 0
		}
	}
	tier := "L1"
	promote := func(cand string) {
		if rank(cand) > rank(tier) {
			tier = cand
		}
	}
	for _, s := range sigNames {
		promote(engine.RuleConfidenceTier(s))
	}
	switch {
	case ev.Depth >= 4:
		promote("L4")
	case ev.Depth > 0 || ev.TokenAction == "redeemed":
		promote("L3")
	case isLiveProbeRoute(ev.RouteKind):
		promote("L2")
	}
	return tier
}

func isLiveProbeRoute(rk string) bool {
	switch strings.ToLower(rk) {
	case "ssh_decoy", "redis_decoy", "pg_decoy", "mysql_decoy", "ldap_decoy",
		"memcached_decoy", "amqp_decoy", "grpc_decoy", "mqtt_decoy", "socks_decoy", "mongo_decoy", "kafka_decoy", "nats_decoy", "modbus_decoy",
		"dns_decoy", "smtp_decoy", "ws_decoy", "recon_env", "recon_git", "labyrinth_git":
		return true
	}
	lrk := strings.ToLower(rk)
	return strings.HasPrefix(lrk, "vault_") ||
		strings.HasPrefix(lrk, "consul_") ||
		strings.HasPrefix(lrk, "etcd_") ||
		strings.HasPrefix(lrk, "search_") ||
		strings.HasPrefix(lrk, "agent_trap_") ||
		strings.HasPrefix(lrk, "registry_") ||
		strings.HasPrefix(lrk, "container_api_") ||
		strings.HasPrefix(lrk, "cloud_meta_") ||
		strings.HasPrefix(lrk, "labyrinth_s3_") ||
		strings.HasPrefix(lrk, "ai_gateway_")
}

func inferLiveProtocol(routeKind, method, reqPath, userAgent string) string {
	rk := strings.ToLower(routeKind)
	m := strings.ToUpper(method)
	lp := strings.ToLower(reqPath)
	if idx := strings.IndexByte(lp, '?'); idx >= 0 {
		lp = lp[:idx]
	}
	ua := strings.ToLower(userAgent)
	switch {
	case rk == "ssh_decoy" || m == "SSH" || lp == "/ssh" || strings.HasPrefix(lp, "/ssh/"):
		return "ssh"
	case rk == "redis_decoy" || m == "REDIS":
		return "redis"
	case rk == "pg_decoy" || m == "POSTGRES":
		return "postgres"
	case rk == "mysql_decoy" || m == "MYSQL" || lp == "/mysql" || strings.HasPrefix(lp, "/mysql/"):
		return "mysql"
	case rk == "ldap_decoy" || m == "LDAP" || lp == "/ldap" || strings.HasPrefix(lp, "/ldap/"):
		return "ldap"
	case rk == "memcached_decoy" || m == "MEMCACHED" || lp == "/memcached" || strings.HasPrefix(lp, "/memcached/"):
		return "memcached"
	case rk == "amqp_decoy" || m == "AMQP" || lp == "/amqp" || strings.HasPrefix(lp, "/amqp/"):
		return "amqp"
	case rk == "grpc_decoy" || m == "GRPC" || lp == "/grpc" || strings.HasPrefix(lp, "/grpc/"):
		return "grpc"
	case rk == "mqtt_decoy" || m == "MQTT" || lp == "/mqtt" || strings.HasPrefix(lp, "/mqtt/"):
		return "mqtt"
	case rk == "socks_decoy" || m == "SOCKS5" || lp == "/socks5" || strings.HasPrefix(lp, "/socks5/"):
		return "socks5"
	case rk == "mongo_decoy" || m == "MONGODB" || lp == "/mongo" || strings.HasPrefix(lp, "/mongo/") || lp == "/mongodb" || strings.HasPrefix(lp, "/mongodb/"):
		return "mongodb"
	case rk == "kafka_decoy" || m == "KAFKA" || lp == "/kafka" || strings.HasPrefix(lp, "/kafka/"):
		return "kafka"
	case rk == "nats_decoy" || m == "NATS" || lp == "/nats" || strings.HasPrefix(lp, "/nats/"):
		return "nats"
	case rk == "modbus_decoy" || m == "MODBUS" || lp == "/modbus" || strings.HasPrefix(lp, "/modbus/"):
		return "modbus"
	case rk == "dns_decoy" || m == "DNS" || lp == "/dns" || strings.HasPrefix(lp, "/dns/"):
		return "dns"
	case rk == "smtp_decoy" || m == "SMTP" || lp == "/smtp" || strings.HasPrefix(lp, "/smtp/"):
		return "smtp"
	case rk == "ws_decoy" || rk == "ws_upgrade_required" || m == "WEBSOCKET" || lp == "/ws" || strings.HasSuffix(lp, "/ws"):
		return "websocket"
	case strings.HasPrefix(rk, "vault_") || isLiveVaultPath(lp):
		return "vault"
	case strings.HasPrefix(rk, "consul_") || isLiveConsulPath(lp):
		return "consul"
	case strings.HasPrefix(rk, "etcd_") || strings.HasPrefix(lp, "/v3/"):
		return "etcd"
	case strings.HasPrefix(rk, "search_") || isLiveSearchPath(lp):
		return "search"
	case strings.HasPrefix(rk, "agent_trap_") || isLiveAgentTrapPath(lp):
		return "agent_trap"
	case strings.HasPrefix(rk, "registry_"):
		return "registry"
	case strings.HasPrefix(rk, "container_api_"):
		return "container_api"
	case isLiveRegistryPath(lp):
		return "registry"
	case lp == "/_ping" || lp == "/version" || lp == "/containers/json" || lp == "/containers/create" ||
		strings.HasPrefix(lp, "/containers/") || lp == "/images/json" || strings.HasPrefix(lp, "/images/") ||
		lp == "/v2" || strings.HasPrefix(lp, "/v2/"):
		return "container_api"
	case strings.HasPrefix(rk, "ai_gateway_") ||
		lp == "/v1/models" || lp == "/v1/chat/completions" || lp == "/v1/files" ||
		lp == "/api/v1/rag" || strings.HasPrefix(lp, "/api/v1/rag/"):
		return "ai_gateway"
	case rk == "labyrinth_git" || rk == "recon_git" || lp == "/.git" || strings.HasPrefix(lp, "/.git/"):
		return "git"
	case strings.HasPrefix(rk, "labyrinth_s3_") || lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return "s3"
	case strings.HasPrefix(rk, "mcp_") || lp == "/mcp" || strings.HasPrefix(lp, "/mcp/"):
		return "mcp"
	case strings.HasPrefix(rk, "graphql_") || lp == "/graphql":
		return "graphql"
	case rk == "" && strings.HasPrefix(ua, "amqp-client/"):
		return "amqp"
	case rk == "" && (m == "" || m == "POST") && strings.HasPrefix(ua, "grpc-client/"):
		return "grpc"
	case rk == "" && m == "" && strings.HasPrefix(ua, "mqtt-client/"):
		return "mqtt"
	case rk == "" && m == "" && strings.HasPrefix(ua, "socks5-client/"):
		return "socks5"
	case rk == "" && m == "" && strings.HasPrefix(ua, "mongo-client/"):
		return "mongodb"
	case rk == "" && m == "" && strings.HasPrefix(ua, "kafka-client/"):
		return "kafka"
	case rk == "" && m == "" && strings.HasPrefix(ua, "nats-client/"):
		return "nats"
	case rk == "" && m == "" && strings.HasPrefix(ua, "modbus-client/"):
		return "modbus"
	case m != "" || lp != "" || rk != "":
		return "http"
	default:
		return ""
	}
}

func inferLiveMITRE(routeKind, method, reqPath, userAgent, proto, tokenAction string, signals []string, rule, summary string) []string {
	rk := strings.ToLower(routeKind)
	m := strings.ToUpper(method)
	lp := strings.ToLower(reqPath)
	if idx := strings.IndexByte(lp, '?'); idx >= 0 {
		lp = lp[:idx]
	}
	ua := strings.ToLower(userAgent)
	ta := strings.ToLower(tokenAction)
	isLegacyContainerAPI := strings.HasPrefix(rk, "container_api_")

	hasRule := func(targets ...string) bool {
		lr := strings.ToLower(rule)
		for _, t := range targets {
			if lr == t {
				return true
			}
			for _, s := range signals {
				if strings.ToLower(s) == t {
					return true
				}
			}
		}
		return false
	}

	var ids []string
	// 1. T1595 Active Scanning
	if hasRule(engine.SignalReconLureHit) ||
		strings.HasPrefix(rk, "recon_") || strings.HasPrefix(rk, "labyrinth_") ||
		strings.HasPrefix(rk, "catch_all") || strings.HasPrefix(rk, "decoy_") ||
		strings.HasPrefix(rk, "agent_trap_") ||
		lp == "/.env" || lp == "/robots.txt" || lp == "/sitemap.xml" ||
		lp == "/openapi.json" || lp == "/swagger.json" || lp == "/actuator" ||
		strings.HasPrefix(lp, "/actuator/") || isLiveAgentTrapPath(lp) {
		ids = append(ids, "T1595")
	}
	// 2. T1552.001 Credentials in Files
	if rk == "recon_env" || rk == "recon_git" || rk == "labyrinth_git" ||
		rk == "labyrinth_s3_object" || rk == "k8s_secrets" || strings.HasPrefix(rk, "secret_") ||
		lp == "/.env" || lp == "/.git" || strings.HasPrefix(lp, "/.git/") ||
		lp == "/api/v1/secrets" || strings.HasPrefix(lp, "/api/v1/secrets/") ||
		strings.Contains(lp, "kubeconfig") || strings.Contains(lp, "iam-keys") || strings.Contains(lp, "terraform.tfstate") {
		ids = append(ids, "T1552.001")
	}
	// 3. T1552.005 Cloud Instance Metadata API
	if strings.HasPrefix(rk, "cloud_meta_") || strings.HasPrefix(lp, "/latest/meta-data") ||
		lp == "/socks5/imds" || strings.HasPrefix(lp, "/socks5/imds/") {
		ids = append(ids, "T1552.005")
	}
	// 4. T1078 Valid Accounts
	if hasRule(engine.SignalHoneyTokenRedeemed, engine.SignalMultiWorkerCorrelate, engine.SignalStatefulChainPivot) ||
		ta == "redeemed" || rk == "auth_login" || rk == "auth_exchange" {
		ids = append(ids, "T1078")
	}
	// 5. T1021.004 Remote Services: SSH
	if rk == "ssh_decoy" || m == "SSH" || lp == "/ssh" || strings.HasPrefix(lp, "/ssh/") {
		ids = append(ids, "T1021.004")
	}
	// 6. T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (DNS)
	if rk == "dns_decoy" || m == "DNS" || lp == "/dns" || strings.HasPrefix(lp, "/dns/") {
		ids = append(ids, "T1048.003")
	}
	// 7. T1213 Data from Information Repositories
	if rk == "labyrinth_git" || strings.HasPrefix(rk, "labyrinth_s3_") ||
		rk == "redis_decoy" || rk == "pg_decoy" || rk == "mysql_decoy" ||
		rk == "memcached_decoy" || rk == "amqp_decoy" || rk == "grpc_decoy" ||
		rk == "mqtt_decoy" || rk == "mongo_decoy" || rk == "kafka_decoy" || rk == "nats_decoy" || rk == "modbus_decoy" ||
		strings.HasPrefix(rk, "registry_") || strings.HasPrefix(rk, "ai_gateway_") ||
		m == "REDIS" || m == "POSTGRES" || m == "MYSQL" || m == "MEMCACHED" ||
		m == "AMQP" || m == "GRPC" || m == "MQTT" || m == "MONGODB" || m == "KAFKA" || m == "NATS" || m == "MODBUS" ||
		lp == "/s3" || strings.HasPrefix(lp, "/s3/") ||
		lp == "/mysql" || strings.HasPrefix(lp, "/mysql/") ||
		lp == "/memcached" || strings.HasPrefix(lp, "/memcached/") ||
		lp == "/amqp" || strings.HasPrefix(lp, "/amqp/") ||
		lp == "/grpc" || strings.HasPrefix(lp, "/grpc/") ||
		lp == "/mqtt" || strings.HasPrefix(lp, "/mqtt/") ||
		lp == "/mongo" || strings.HasPrefix(lp, "/mongo/") ||
		lp == "/mongodb" || strings.HasPrefix(lp, "/mongodb/") ||
		lp == "/kafka" || strings.HasPrefix(lp, "/kafka/") ||
		lp == "/nats" || strings.HasPrefix(lp, "/nats/") ||
		lp == "/modbus" || strings.HasPrefix(lp, "/modbus/") ||
		(!isLegacyContainerAPI && isLiveRegistryPath(lp)) ||
		lp == "/v1/models" || lp == "/v1/chat/completions" || lp == "/v1/files" ||
		lp == "/api/v1/rag" || strings.HasPrefix(lp, "/api/v1/rag/") ||
		(proto == "amqp" && strings.HasPrefix(ua, "amqp-client/")) ||
		(proto == "grpc" && strings.HasPrefix(ua, "grpc-client/")) ||
		(proto == "mqtt" && strings.HasPrefix(ua, "mqtt-client/")) ||
		(proto == "mongodb" && strings.HasPrefix(ua, "mongo-client/")) ||
		(proto == "kafka" && strings.HasPrefix(ua, "kafka-client/")) ||
		(proto == "nats" && strings.HasPrefix(ua, "nats-client/")) ||
		(proto == "modbus" && strings.HasPrefix(ua, "modbus-client/")) {
		ids = append(ids, "T1213")
	}
	// 8. T1190 Exploit Public-Facing Application
	if hasRule(engine.SignalExploitProbeCaptured) ||
		rk == "mcp_probe" || rk == "graphql_probe" || strings.HasPrefix(rk, "catch_all") ||
		rk == "decoy_actuator" || ta == "invalid" || lp == "/modbus/write" {
		ids = append(ids, "T1190")
	}
	// 9. T1592 Gather Victim Host Information
	if rk == "recon_openapi" || rk == "mcp_initialize" || rk == "mcp_tools_list" ||
		rk == "graphql_introspection" || rk == "ai_gateway_models" ||
		strings.HasPrefix(rk, "service_") || strings.HasPrefix(rk, "node_") || strings.HasPrefix(rk, "agent_trap_") ||
		lp == "/openapi.json" || lp == "/swagger.json" || lp == "/mcp" || lp == "/graphql" || lp == "/v1/models" ||
		lp == "/modbus/device-id" ||
		strings.HasPrefix(lp, "/mcp/") || strings.HasPrefix(lp, "/api/v1/services") ||
		strings.HasPrefix(lp, "/api/v1/nodes/") || isLiveAgentTrapPath(lp) {
		ids = append(ids, "T1592")
	}
	// 10. T1071.003 Mail Protocols (SMTP)
	if rk == "smtp_decoy" || m == "SMTP" || lp == "/smtp" || strings.HasPrefix(lp, "/smtp/") {
		ids = append(ids, "T1071.003")
	}
	// 11. T1610 Deploy Container
	if !strings.HasPrefix(rk, "registry_") &&
		(strings.HasPrefix(rk, "container_api_") ||
			strings.Contains(strings.ToLower(summary), "container_escape_attempt") ||
			lp == "/containers/create" || lp == "/containers/json" || lp == "/images/json" ||
			((lp == "/v2" || strings.HasPrefix(lp, "/v2/")) && !isLiveRegistryPath(lp))) {
		ids = append(ids, "T1610")
	}
	// 12. T1087.002 Domain Account Discovery (LDAP)
	if rk == "ldap_decoy" || m == "LDAP" || lp == "/ldap" || strings.HasPrefix(lp, "/ldap/") {
		ids = append(ids, "T1087.002")
	}
	// 13. T1555.006 Cloud Secrets Management Stores
	if strings.HasPrefix(rk, "vault_") || strings.HasPrefix(rk, "consul_") || strings.HasPrefix(rk, "etcd_") ||
		isLiveVaultPath(lp) || isLiveConsulPath(lp) || strings.HasPrefix(lp, "/v3/") {
		ids = append(ids, "T1555.006")
	}
	// 14. T1530 Data from Cloud Storage (Search / OCI Registry v2)
	if strings.HasPrefix(rk, "search_") || strings.HasPrefix(rk, "registry_") ||
		isLiveSearchPath(lp) || (!isLegacyContainerAPI && isLiveRegistryPath(lp)) {
		ids = append(ids, "T1530")
	}
	return ids
}

func isLiveAgentTrapPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/.well-known/agent.json", "/.well-known/agent-card.json",
		"/llms.txt", "/llms-full.txt",
		"/.well-known/ai-plugin.json", "/ai-plugin.json", "/openapi-internal.json":
		return true
	}
	return false
}

func isLiveVaultPath(p string) bool {
	switch p {
	case "/v1/sys/health", "/v1/sys/seal-status", "/v1/sys/mounts",
		"/v1/auth/token/lookup-self", "/v1/secret/data", "/v1/secret/metadata":
		return true
	}
	return strings.HasPrefix(p, "/v1/secret/data/") || strings.HasPrefix(p, "/v1/secret/metadata/")
}

func isLiveConsulPath(p string) bool {
	switch p {
	case "/v1/agent/self", "/v1/catalog/services", "/v1/kv":
		return true
	}
	return strings.HasPrefix(p, "/v1/kv/")
}

func isLiveSearchPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/_cluster/health", "/_cat/indices", "/_cat/nodes", "/_mapping", "/_search":
		return true
	}
	const searchSuffix = "/_search"
	if len(p) <= len(searchSuffix)+1 || !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, searchSuffix) {
		return false
	}
	idx := p[1 : len(p)-len(searchSuffix)]
	return isLiveValidSearchIndex(idx)
}

func isLiveValidSearchIndex(idx string) bool {
	if len(idx) < 1 || len(idx) > 64 || strings.Contains(idx, "..") {
		return false
	}
	switch idx {
	case "s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws":
		return false
	}
	c0 := idx[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(idx); i++ {
		c := idx[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isLiveHexLower(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isLiveRegistryPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/v2" || p == "/v2/_catalog" {
		return true
	}
	if !strings.HasPrefix(p, "/v2/") {
		return false
	}
	rest := p[len("/v2/"):]
	if strings.HasSuffix(rest, "/tags/list") {
		repo := strings.TrimSuffix(rest, "/tags/list")
		return isValidLiveRegistryRepoName(repo)
	}
	if idx := strings.LastIndex(rest, "/manifests/"); idx > 0 {
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		return isValidLiveRegistryRepoName(repo) && isValidLiveRegistryRef(ref)
	}
	if idx := strings.LastIndex(rest, "/blobs/"); idx > 0 {
		repo := rest[:idx]
		digest := rest[idx+len("/blobs/"):]
		return isValidLiveRegistryRepoName(repo) && isValidLiveRegistryDigest(digest)
	}
	return false
}

func isValidLiveRegistryRepoName(repo string) bool {
	if len(repo) < 1 || len(repo) > 128 || strings.Contains(repo, "..") {
		return false
	}
	segs := strings.Split(repo, "/")
	if len(segs) < 1 || len(segs) > 4 {
		return false
	}
	for _, seg := range segs {
		if len(seg) == 0 {
			return false
		}
		c0 := seg[0]
		if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidLiveRegistryRef(ref string) bool {
	if isValidLiveRegistryDigest(ref) {
		return true
	}
	if len(ref) < 1 || len(ref) > 128 || ref == "." || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isValidLiveRegistryDigest(d string) bool {
	const prefix = "sha256:"
	return strings.HasPrefix(d, prefix) && len(d) == len(prefix)+64 && isLiveHexLower(d[len(prefix):])
}

func isLiveSensitiveParamKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "passwd", "pwd", "pass", "passphrase",
		"secret", "client_secret", "token", "access_token", "refresh_token",
		"id_token", "api_key", "apikey", "auth", "authorization",
		"private_key", "credential", "credentials", "session_secret":
		return true
	default:
		return false
	}
}

func redactLiveQuerySecrets(query string) string {
	if query == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(query))
	start := 0
	for start <= len(query) {
		end := start
		for end < len(query) && query[end] != '&' && query[end] != ';' {
			end++
		}
		part := query[start:end]
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			k := part[:eq]
			if isLiveSensitiveParamKey(k) {
				out.WriteString(k)
				out.WriteString("=[REDACTED]")
			} else {
				out.WriteString(part)
			}
		} else {
			out.WriteString(part)
		}
		if end >= len(query) {
			break
		}
		out.WriteByte(query[end])
		start = end + 1
	}
	return out.String()
}

var liveSensitiveTextMarkers = []struct {
	prefix string
	sep    byte
}{
	{"authorization: bearer ", ' '},
	{"authorization: basic ", ' '},
	{"client_secret=", '='},
	{"refresh_token=", '='},
	{"access_token=", '='},
	{"maint_tok=", '='},
	{"private_key=", '='},
	{"passphrase=", '='},
	{"password=", '='},
	{"password:", ':'},
	{"passwd=", '='},
	{"passwd:", ':'},
	{"secret=", '='},
	{"secret:", ':'},
	{"api_key=", '='},
	{"apikey=", '='},
	{"bearer ", ' '},
	{"pwd=", '='},
	{"pwd:", ':'},
	{"pass=", '='},
}

func redactLiveSensitiveText(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	i := 0
	changed := false
	for i < len(s) {
		matched := false
		if i == 0 || !isLiveIdentChar(s[i-1]) {
			for _, m := range liveSensitiveTextMarkers {
				if hasLiveASCIIPrefixFold(s[i:], m.prefix) {
					if !changed {
						out.Grow(len(s) + 16)
						out.WriteString(s[:i])
						changed = true
					}
					valStart := i + len(m.prefix)
					if m.sep == ':' {
						for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
							valStart++
						}
					}
					out.WriteString(s[i:valStart])
					valEnd := scanLiveSecretEnd(s, valStart)
					out.WriteString("[REDACTED]")
					i = valEnd
					matched = true
					break
				}
			}
		}
		if !matched {
			if changed {
				out.WriteByte(s[i])
			}
			i++
		}
	}
	if !changed {
		return s
	}
	return out.String()
}

func hasLiveASCIIPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func isLiveIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func scanLiveSecretEnd(s string, start int) int {
	if start >= len(s) {
		return start
	}
	if s[start] == '"' || s[start] == '\'' {
		quote := s[start]
		for j := start + 1; j < len(s); j++ {
			if s[j] == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if s[j] == quote {
				return j + 1
			}
		}
		return len(s)
	}
	j := start
	for j < len(s) {
		c := s[j]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '&' || c == ';' || c == ',' || c == ')' || c == ']' || c == '}' {
			break
		}
		j++
	}
	return j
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
