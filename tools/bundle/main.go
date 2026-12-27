// Command bundle packages the product from the repository root. It has no
// network, publishing, or installation step. The product itself never imports it.
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
)

var targets = []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64", "windows-arm64"}

func executable(platform string) string {
	return releaseFile(platform, "ouroboros")
}
func build(platform, path string) error { return buildCommand(platform, path, "ouroboros") }
func buildCommand(platform, path, name string) error {
	if name != "ouroboros" && name != "adapt" && name != "rotation" && name != "observe" && name != "renew" {
		return errors.New("unexpected release command")
	}
	goos, arch, ok := strings.Cut(platform, "-")
	if !ok {
		return errors.New("invalid platform")
	}
	bin := "go"
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", bin), "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOWORK=off")
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func validate(platform, path string) error { return validateCommand(platform, path, "ouroboros") }
func validateCommand(platform, path, name string) error {
	info, e := buildinfo.ReadFile(path)
	if e != nil {
		return e
	}
	kv := map[string]string{}
	for _, x := range info.Settings {
		kv[x.Key] = x.Value
	}
	if info.Path != "github.com/chuali-zi/Ouroboros/cmd/"+name || kv["GOOS"]+"-"+kv["GOARCH"] != platform || kv["CGO_ENABLED"] != "0" || kv["-trimpath"] != "true" || len(info.Deps) != 0 {
		return errors.New("unexpected build metadata")
	}
	return nil
}
func checksum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func run(out string, all bool) error {
	tmp, e := os.MkdirTemp("", "ouroboros-release-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	host := runtime.GOOS + "-" + runtime.GOARCH
	local := filepath.Join(tmp, executable(host))
	if e = build(host, local); e != nil {
		return e
	}
	v, e := exec.Command(local, "version").Output()
	if e != nil {
		return e
	}
	parts := strings.Fields(string(v))
	if len(parts) < 2 || strings.Trim(parts[1], "v0123456789.") != "" {
		return errors.New("unexpected version")
	}
	demo, e := exec.Command(local, "demo", "-out", "-").Output()
	if e != nil {
		return e
	}
	var common []artifact.File
	for _, pair := range [][2]string{{"docs/quickstart.md", "README.md"}, {"SECURITY.md", "SECURITY.md"}, {"config/workshop.json", "workshop.json"}} {
		b, e := os.ReadFile(pair[0])
		if e != nil {
			return e
		}
		common = append(common, artifact.Regular(pair[1], b))
	}
	common = append(common, artifact.Regular("observation.html", demo))
	list := []string{host}
	if all {
		list = targets
	}
	if e = os.Mkdir(out, 0755); e != nil {
		return e
	}
	var sums strings.Builder
	for _, p := range list {
		name := executable(p)
		bin := local
		if p != host {
			bin = filepath.Join(tmp, p+"-"+name)
			if e = build(p, bin); e != nil {
				return e
			}
		}
		if e = validate(p, bin); e != nil {
			return fmt.Errorf("%s: %w", p, e)
		}
		b, e := os.ReadFile(bin)
		if e != nil {
			return e
		}
		id := "Ouroboros-" + parts[1] + "-" + p
		description := fmt.Sprintf("%s\n%s\nCGO_ENABLED=0\n%s  %s\n", id, runtime.Version(), checksum(b), name)
		files := append([]artifact.File{{Name: name, Data: b, Mode: 0755}, artifact.Regular("BUILD.txt", []byte(description))}, common...)
		archive, e := artifact.Pack(files)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(out, id+".zip"), archive, 0644); e != nil {
			return e
		}
		fmt.Fprintf(&sums, "%s  %s.zip\n", checksum(archive), id)
		fmt.Println(id)
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(sums.String()), 0644)
}
func main() {
	out := flag.String("out", "dist", "new output folder")
	all := flag.Bool("all", false, "also cross-compile Linux, macOS and Windows for amd64 and arm64")
	offline := flag.Bool("offline", false, "package the four offline browser pages and three presets without a native executable")
	adaptive := flag.Bool("adaptive", false, "bundle the offline adaptation desk, native adapter, handover tools and service for each target")
	withRenew := flag.Bool("renew", false, "bundle the complete local trial including cross-batch comparison, closed events and observation")
	observed := flag.Bool("observe", false, "add the opt-in local MCP observer and synthetic example to -adaptive")
	review := flag.Bool("review", false, "include architecture, paired results, longer scenarios and the reference survey in an offline review kit")
	flag.Parse()
	if *withRenew {
		*adaptive = true
		*observed = true
	}
	if flag.NArg() != 0 || (*observed && !*adaptive) || (*adaptive && (*offline || *review)) || (*offline && *all) || (*review && (*all || *offline)) {
		flag.Usage()
		os.Exit(2)
	}
	var e error
	if *adaptive {
		e = runAdaptive(*out, *all, *observed, *withRenew)
	} else if *offline || *review {
		e = runBrowser(*out, *review)
	} else {
		e = run(*out, *all)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
