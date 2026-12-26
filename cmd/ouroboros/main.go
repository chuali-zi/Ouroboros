// Command ouroboros starts a local synthetic workflow and a separate observer.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/server"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

const version = "v0.2.0"
const usage = `Ouroboros / 衔尾蛇
  ouroboros serve [-listen 127.0.0.1:8080] [-console 127.0.0.1:8081]
  ouroboros check [-scenario config/workshop.json]
  ouroboros demo [-out observation.html]
  ouroboros version
Use a subcommand with -h for flags. Both endpoints are loopback-only.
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
		dest := flags.String("out", "observation.html", "write an offline, synthetic replay to a new file (- for stdout)")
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
			f.Close()
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		fmt.Fprintln(out, "Replay:", *dest)
		return nil
	case "serve", "check": // shared, validated options
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	scenario := flags.String("scenario", "", "path to a scenario (default: built-in config/workshop.json)")
	l := engine.Defaults()
	flags.IntVar(&l.Sessions, "sessions", l.Sessions, "simultaneous session slots")
	flags.IntVar(&l.Steps, "steps", l.Steps, "maximum workspace steps per session")
	flags.IntVar(&l.Writes, "writes", l.Writes, "maximum successful reviews per session (0: read-only)")
	flags.IntVar(&l.Events, "events", l.Events, "event ring capacity")
	flags.IntVar(&l.Bytes, "bytes", l.Bytes, "successful workspace response bytes per session")
	flags.IntVar(&l.IdleSeconds, "idle", l.IdleSeconds, "idle timeout in seconds")
	flags.IntVar(&l.LifetimeSeconds, "lifetime", l.LifetimeSeconds, "absolute lifetime in seconds")
	var listen, ops, keyFile string
	if cmd == "serve" {
		flags.StringVar(&listen, "listen", "127.0.0.1:8080", "visitor loopback address")
		flags.StringVar(&ops, "console", "127.0.0.1:8081", "observer loopback address or off")
		flags.StringVar(&keyFile, "key-file", "", "read a private bearer key from this file instead of printing a temporary one")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	raw := config.Workshop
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
	store, err := engine.New(w, l, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Ouroboros %s · %s [%s] · %d batches · %d tickets\n%s\n", version, w.Version(), w.ID(), w.Count(), w.Count()*scene.Lanes, l)
	if cmd == "check" {
		return nil
	}
	public, err := server.Local(listen)
	if err != nil {
		return err
	}
	defer public.Close()
	desk := "http://" + public.Addr().String() + "/desk"
	endpoints := []server.Endpoint{{Listener: public, Handler: site.New(store), Connections: 64}}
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
		front, err := console.New(store, desk, key, version)
		if err != nil {
			return err
		}
		endpoints = append(endpoints, server.Endpoint{Listener: local, Handler: front, Connections: 8})
		observer = "http://" + local.Addr().String() + "/"
		if keyFile == "" {
			observer += "#key=" + key
		}
	} else if keyFile != "" {
		return errors.New("-key-file requires an observer")
	}
	fmt.Fprintln(out, "Desk:", desk)
	fmt.Fprintln(out, "Observer (private):", observer)
	fmt.Fprintln(out, "Local, synthetic data only. SIGINT or SIGTERM to stop.")
	return server.Run(ctx, store.Sweep, endpoints...)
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
