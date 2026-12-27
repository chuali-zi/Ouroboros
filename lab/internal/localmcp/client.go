package localmcp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	latest  = "2025-11-25"
	prior   = "2025-06-18"
	maxLine = 32 << 10
	plan    = "handover_plan"
	view    = "handover_view"
	decide  = "handover_decide"
	read    = "handover_receipt"
	stop    = "handover_stop"
)

// Client serializes all exchanges. Close it after use, even after Stop:
// a stopped ledger still allows inspection and idempotent replays.
type Client struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	unwatch   func() bool
	proc      *exec.Cmd
	in        io.WriteCloser
	out       *bufio.Reader
	id, limit int
	observed  bool
	closed    bool
	closeErr  error
}

func Open(ctx context.Context, binary, scenario, review string, limit int) (*Client, error) {
	return OpenVersion(ctx, binary, scenario, review, limit, latest)
}

// OpenVersion starts exactly one local rotation subprocess. The caller
// supplies trusted paths, never a shell command or a remote endpoint.
func OpenVersion(ctx context.Context, binary, scenario, review string, limit int, protocol string) (*Client, error) {
	return openLocal(ctx, binary, scenario, review, "", limit, protocol)
}

// OpenObserved runs a trusted local observe executable in an existing
// private directory. The experiment uses 64 decisions and the current
// protocol. Keep its directory separate from the reviewed input files.
func OpenObserved(ctx context.Context, binary, scenario, review, dir string, limit int) (*Client, error) {
	if dir == "" || limit != 64 {
		return nil, errors.New("localmcp: expected a private directory and a 64-step observed session")
	}
	absolute, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	if info, e := os.Lstat(absolute); e != nil || !info.IsDir() {
		return nil, errors.New("localmcp: invalid observation directory")
	}
	return openLocal(ctx, binary, scenario, review, absolute, limit, latest)
}

func openLocal(ctx context.Context, binary, scenario, review, dir string, limit int, protocol string) (*Client, error) {
	if ctx == nil || limit < 1 || limit > 1_000_000 || (protocol != latest && protocol != prior) {
		return nil, errors.New("localmcp: invalid context, limit or protocol")
	}
	for _, p := range []*string{&binary, &scenario, &review} {
		if *p == "" {
			return nil, errors.New("localmcp: expected local paths")
		}
		path, err := filepath.Abs(*p)
		if err != nil {
			return nil, err
		}
		*p = path
	}
	timeout := 2 * time.Minute
	args := []string{"-mcp", "-scenario", scenario, "-review", review, "-limit", strconv.Itoa(limit)}
	if dir != "" {
		timeout = 5 * time.Minute
		args = append(args, "-dir", dir)
	}
	session, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(session, binary, args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		_ = in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		_ = in.Close()
		_ = out.Close()
		return nil, err
	}
	c := &Client{ctx: session, cancel: cancel, proc: cmd, in: in, out: bufio.NewReaderSize(out, maxLine+1), limit: limit, observed: dir != ""}
	if err := c.handshake(protocol); err != nil {
		c.finish(true)
		return nil, err
	}
	if err := session.Err(); err != nil {
		c.finish(true)
		return nil, err
	}
	// CommandContext interrupts a blocked read/write. The callback also
	// reaps an idle child when a caller cancels between requests.
	c.mu.Lock()
	c.unwatch = context.AfterFunc(session, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.finish(true)
	})
	c.mu.Unlock()
	return c, nil
}

func (c *Client) Plan() (Result, error) { return c.call(plan, struct{}{}) }
func (c *Client) View() (Result, error) { return c.call(view, struct{}{}) }
func (c *Client) Decide(step, slot int, action string) (Result, error) {
	if c.observed && action != "advance" && action != "return" {
		return Result{}, errors.New("localmcp: unsupported observed action")
	}
	if len(action) > maxLine {
		return Result{}, errors.New("localmcp: oversized action")
	}
	return c.call(decide, map[string]any{"step": step, "slot": slot, "action": action})
}
func (c *Client) Read(step int) (Result, error) { return c.call(read, map[string]int{"step": step}) }
func (c *Client) Stop() (Result, error)         { return c.call(stop, struct{}{}) }

func (c *Client) call(name string, args any) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Result{}, errors.New("localmcp: session closed")
	}
	if err := c.ctx.Err(); err != nil {
		c.finish(true)
		return Result{}, err
	}
	raw, err := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	if err == nil {
		var r Result
		r, err = decodeResult(raw, name, c.limit)
		if err == nil {
			return r, nil
		}
	}
	c.finish(true)
	return Result{}, err
}

// Close sends EOF, waits for process exit and is safe to repeat.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finish(false)
	return c.closeErr
}

// Called once under mu or before the client has been published. Never
// Wait concurrently with reading stdout. exec.Cmd owns the pipe ends.
func (c *Client) finish(abort bool) {
	if c.closed {
		return
	}
	c.closed = true
	if c.unwatch != nil {
		c.unwatch()
	}
	if abort || c.ctx.Err() != nil {
		c.closeErr = c.ctx.Err()
		c.cancel()
		_ = c.in.Close()
		_ = c.proc.Wait()
		return
	}
	timer := time.AfterFunc(2*time.Second, c.cancel)
	defer timer.Stop()
	defer c.cancel()
	err := c.in.Close()
	if _, e := c.out.ReadByte(); e != io.EOF {
		err = errors.New("localmcp: unexpected output after EOF")
		c.cancel()
	}
	c.closeErr = errors.Join(err, c.proc.Wait())
}
