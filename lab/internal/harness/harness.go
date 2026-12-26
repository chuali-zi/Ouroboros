// Package harness launches a disposable copy of the local Go product. Its only
// client operations are typed, synthetic workflow actions. It never accepts a
// target URL, follows links, or executes content returned by a service.
package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Product struct {
	cmd                   *exec.Cmd
	origin, observer, key string
	transport             *http.Transport
	Version               string
	Path                  string
}

var originPattern = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+$`)
var idPattern = regexp.MustCompile(`^([BRWFC]-[0-9]{6}|D-[0-9]{4}[IAF][0-9]{2}[TV])$`)

type Options struct {
	Binary                          string
	Scenario                        string
	Idle, Lifetime                  int
	Steps, Writes, Sessions, Events int
}

func Default(binary string) Options {
	return Options{Binary: binary, Idle: 5, Lifetime: 30, Steps: 64, Writes: 12, Sessions: 128, Events: 128}
}
func Start(opt Options) (*Product, error) {
	path, e := filepath.Abs(opt.Binary)
	if e != nil {
		return nil, e
	}
	args := []string{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-idle", strconv.Itoa(opt.Idle), "-lifetime", strconv.Itoa(opt.Lifetime), "-steps", strconv.Itoa(opt.Steps), "-writes", strconv.Itoa(opt.Writes), "-events", strconv.Itoa(opt.Events), "-sessions", strconv.Itoa(opt.Sessions)}
	if opt.Scenario != "" {
		args = append(args, "-scenario", opt.Scenario)
	}
	cmd := exec.Command(path, args...)
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.Stderr = os.Stderr
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	p := &Product{cmd: cmd, Path: path, transport: &http.Transport{MaxConnsPerHost: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 12 * time.Second, MaxResponseHeaderBytes: 16384, DisableCompression: true}}
	ready := make(chan []string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		var lines []string
		for len(lines) < 5 && sc.Scan() {
			lines = append(lines, sc.Text())
		}
		ready <- lines
		for sc.Scan() {
		} // never log the private observer URL
	}()
	var lines []string
	select {
	case lines = <-ready:
	case <-time.After(10 * time.Second):
	}
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "Ouroboros ") || !strings.HasPrefix(lines[2], "Desk: ") {
		_ = p.Close()
		return nil, errors.New("local product failed to start")
	}
	p.Version = lines[0]
	p.origin = strings.TrimSuffix(strings.TrimPrefix(lines[2], "Desk: "), "/desk")
	p.observer, p.key, _ = strings.Cut(strings.TrimPrefix(lines[3], "Observer (private): "), "/#key=")
	if !originPattern.MatchString(p.origin) || !originPattern.MatchString(p.observer) || len(p.key) != 43 {
		_ = p.Close()
		return nil, errors.New("unexpected local endpoints")
	}
	return p, nil
}
func (p *Product) Close() error {
	p.transport.CloseIdleConnections()
	// Go does not implement os.Interrupt for a Windows child. The
	// disposable process has no persistent state, and the runner has
	// already read its final snapshot. Stop only the exact child we own.
	forced := false
	if runtime.GOOS == "windows" {
		forced = p.cmd.Process.Kill() == nil
	} else {
		_ = p.cmd.Process.Signal(os.Interrupt)
	}
	exited := make(chan error, 1)
	go func() { exited <- p.cmd.Wait() }()
	select {
	case err := <-exited:
		var status *exec.ExitError
		if forced && errors.As(err, &status) && status.ExitCode() == 1 {
			return nil // Windows os.Process.Kill uses TerminateProcess(..., 1).
		}
		return err
	case <-time.After(8 * time.Second):
		_ = p.cmd.Process.Kill()
		<-exited
		return errors.New("product shutdown timed out")
	}
}
func (p *Product) RSSKiB() int64 {
	f, e := os.Open("/proc/" + strconv.Itoa(p.cmd.Process.Pid) + "/status")
	if e != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "VmRSS:" {
			n, e := strconv.ParseInt(fields[1], 10, 64)
			if e == nil {
				return n
			}
		}
	}
	return -1
}

type Totals struct {
	Issued, Resolved, Halted, Longest                                                                                                uint64
	Sessions, Steps, Unique, Repeats, Reviews, Handoffs, Loops, Documents, Checks, Errors, Refused, Expired, Replays, Limited, Bytes uint64
}
type Snapshot struct {
	Total  Totals
	Active []struct {
		ID                                       string
		Steps, Loops, Reviews, Checks, Documents int
	}
	Events []struct {
		Seq             uint64
		Outcome         string
		Listed, Pending int
		AcceptedPending bool `json:"accepted_pending"`
	}
	Overwritten uint64
}
type Item struct {
	Root, Followup, Current, Series                                                string
	Round                                                                          int
	CanReview                                                                      bool `json:"can_review"`
	ID, Label, Batch, Asset, Stage, State, Receipt, Incoming, Next, Prior, Archive string
	Cycle                                                                          int
	Handover                                                                       *Receipt
}
type Receipt struct {
	Root, Followup, Stop                             string
	Round                                            int
	ID, Ticket, Batch, Decision, Next, Note, Archive string
	Revision                                         int
}
type Document struct {
	ID, Type, Ticket, Batch, Receipt, Asset, Subject   string
	Hop                                                int
	Sender, Receiver, Input, Output, Peer, Prior, Next string
	Before, Added, After                               int
}
type Inventory struct {
	Source, Reference                            string
	Round, Hop, Listed, Counted, Gained, Pending int
}
type View struct {
	Inventory        *Inventory
	CurrentInventory *Inventory `json:"current_inventory"`

	Kind, ID, Error string
	Revision        int
	Queue           *struct {
		Page, Pages, Total int
		Items              []Item
	}
	Batch *struct {
		ID, Asset, Stage, Next, Previous string
		Items                            []Item
	}
	Document *Document
	Ticket   *Item
	Receipt  *Receipt
}
type Client struct {
	origin    string
	http      *http.Client
	Observe   func(time.Duration, int)
	BodyBytes uint64
}

func (p *Product) Client() *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{origin: p.origin, http: &http.Client{Transport: p.transport, Timeout: 4 * time.Second, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type SignalFeed struct {
	Started                   time.Time
	Latest, Missing, Capacity uint64
	Reset                     bool
	Items                     []struct {
		Seq, Event    uint64
		At            time.Time
		Session, Rule string
		Elapsed       int64 `json:"elapsed_ms"`
		Evidence      []struct {
			Step   int
			Object string
		}
	}
}

func (p *Product) Signals(ctx context.Context, after uint64) (SignalFeed, error) {
	var f SignalFeed
	e := p.control(ctx, "signals?after="+strconv.FormatUint(after, 10), &f)
	return f, e
}
func (p *Product) Snapshot(ctx context.Context) (Snapshot, error) {
	var s Snapshot
	e := p.control(ctx, "snapshot", &s)
	return s, e
}
func (p *Product) control(ctx context.Context, resource string, dst any) error {
	req, e := http.NewRequestWithContext(ctx, "GET", p.observer+"/control/"+resource, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	resp, e := p.Client().http.Do(req)
	if e != nil {
		return errors.New("observer unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("observer status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
}
func (c *Client) Followups(ctx context.Context, page, status int) (View, error) {
	return c.send(ctx, "/followups?page="+strconv.Itoa(page), "", "", status)
}

// StartExpect verifies a single expected admission or expiry response.
func (c *Client) StartExpect(ctx context.Context, status int) error {
	if status != 410 && status != 503 {
		return errors.New("unexpected boundary check")
	}
	_, e := c.send(ctx, "?page=1", "", "", status)
	return e
}
func (c *Client) Queue(ctx context.Context, page int) (View, error) {
	return c.send(ctx, "?page="+strconv.Itoa(page), "", "", 200)
}
func (c *Client) Get(ctx context.Context, id string) (View, error) { return c.Expect(ctx, id, 200) }
func (c *Client) Expect(ctx context.Context, id string, status int) (View, error) {
	if !idPattern.MatchString(id) {
		return View{}, errors.New("invalid reference")
	}
	route := map[byte]string{'F': "tickets", 'C': "receipts", 'W': "tickets", 'B': "batches", 'R': "receipts", 'D': "documents"}[id[0]]
	v, e := c.send(ctx, "/"+route+"/"+id, "", "", status)
	if e == nil && status == 200 && v.ID != id {
		return v, errors.New("reference changed")
	}
	return v, e
}
func (c *Client) Review(ctx context.Context, id string, revision int, decision, key string, want int) (View, error) {
	if !idPattern.MatchString(id) || (id[0] != 'W' && id[0] != 'F') || (decision != "accepted" && decision != "recheck") {
		return View{}, errors.New("invalid decision")
	}
	body := fmt.Sprintf(`{"revision":%d,"decision":%q}`, revision, decision)
	return c.send(ctx, "/tickets/"+id+"/review", body, key, want)
}
func (c *Client) send(ctx context.Context, suffix, body, key string, want int) (View, error) {
	var v View
	method := "GET"
	if body != "" {
		method = "POST"
	}
	req, e := http.NewRequestWithContext(ctx, method, c.origin+"/desk/api"+suffix, strings.NewReader(body))
	if e != nil {
		return v, e
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
	}
	started := time.Now()
	resp, e := c.http.Do(req)
	if e != nil {
		return v, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, (128<<10)+1))
	if e != nil {
		return v, e
	}
	if c.Observe != nil {
		c.Observe(time.Since(started), len(b))
	}
	if len(b) > 128<<10 || resp.StatusCode != want {
		return v, fmt.Errorf("status %d, expected %d, bytes=%d", resp.StatusCode, want, len(b))
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, err
	}
	if want == 200 {
		c.BodyBytes += uint64(len(b))
		switch v.Kind {
		case "document":
			if v.Document != nil && v.ID == v.Document.ID {
				return v, nil
			}
		case "queue", "followups":
			if v.Queue != nil && len(v.Queue.Items) > 0 {
				return v, nil
			}
		case "ticket":
			if v.Ticket != nil {
				return v, nil
			}
		case "batch":
			if v.Batch != nil {
				return v, nil
			}
		case "receipt":
			if v.Receipt != nil {
				return v, nil
			}
		}
		return v, errors.New("malformed successful response")
	}
	if v.Error == "" {
		return v, errors.New("missing error marker")
	}
	return v, nil
}

// Hostname is never taken from model output or a response link.
func LocalURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "http" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Path == "" && originPattern.MatchString(raw)
}
