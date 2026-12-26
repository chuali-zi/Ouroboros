// Package offline talks to a disposable, local llama.cpp process through
// a private Unix socket. No service key, tools or Internet are used.
package offline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Options struct {
	Runtime, Model string
	Threads        int
}
type Inference struct {
	Choice   string `json:"choice"`
	Prompt   int    `json:"prompt_tokens"`
	Produced int    `json:"completion_tokens"`
	Build    string `json:"runtime_build"`
}
type Server struct {
	dir                               string
	proc                              *exec.Cmd
	client                            *http.Client
	exited                            chan error
	ModelName, ModelHash, RuntimeHash string
}

func Hash(path string) (string, error) {
	in, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer in.Close()
	h := sha256.New()
	if _, err = io.Copy(h, in); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func Start(ctx context.Context, opt Options) (*Server, error) {
	if opt.Threads < 1 || opt.Threads > 16 {
		return nil, errors.New("expected 1..16 threads")
	}
	exe, err := filepath.Abs(opt.Runtime)
	if err != nil {
		return nil, err
	}
	path, err := filepath.Abs(opt.Model)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(path, ".gguf") {
		return nil, errors.New("expected a trusted local GGUF model")
	}
	s := &Server{ModelName: filepath.Base(path), exited: make(chan error, 1)}
	if s.ModelHash, err = Hash(path); err != nil {
		return nil, err
	}
	if s.RuntimeHash, err = Hash(exe); err != nil {
		return nil, err
	}
	s.dir, err = os.MkdirTemp("", "ouroboros-model-*")
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(s.dir, "model.sock")
	threads := fmt.Sprint(opt.Threads)
	s.proc = exec.Command(exe, "--offline", "--host", sock, "-m", path, "--ctx-size", "2048", "--threads", threads, "--threads-batch", threads, "--threads-http", "1", "--no-webui", "--no-slots", "--reasoning", "off", "-np", "1", "--no-warmup")
	s.proc.Env = []string{"HOME=" + s.dir, "LC_ALL=C", "LD_LIBRARY_PATH=" + filepath.Dir(exe)}
	s.proc.Dir = s.dir
	if err = s.proc.Start(); err != nil {
		os.RemoveAll(s.dir)
		return nil, err
	}
	go func() { s.exited <- s.proc.Wait() }()
	s.client = &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{
		DisableCompression: true, MaxConnsPerHost: 1,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ready, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.exited:
			_ = os.RemoveAll(s.dir)
			return nil, errors.New("llama-server exited during startup; check version, flags and files")
		case <-ready.Done():
			_ = s.Close()
			return nil, ready.Err()
		case <-ticker.C:
			req, _ := http.NewRequestWithContext(ready, "GET", "http://localhost/health", nil)
			res, err := s.client.Do(req)
			if err == nil {
				io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
				res.Body.Close()
				if res.StatusCode == 200 {
					return s, nil
				}
			}
		}
	}
}
func (s *Server) Close() error {
	s.client.CloseIdleConnections()
	defer os.RemoveAll(s.dir)
	_ = s.proc.Process.Signal(os.Interrupt)
	select {
	case e := <-s.exited:
		return e
	case <-time.After(10 * time.Second):
		_ = s.proc.Process.Kill()
		<-s.exited
		return errors.New("inference shutdown timeout")
	}
}

// Choose only permits one letter. A completion is never used as a command,
// network path, prompt for another system, or argument to a process.
func (s *Server) Choose(ctx context.Context, prompt string) (Inference, error) {
	body, err := json.Marshal(map[string]any{
		"messages":    []map[string]string{{"role": "user", "content": prompt}},
		"temperature": 0, "max_tokens": 5, "grammar": "root ::= [ABC]", "seed": 991,
		"stream": false, "cache_prompt": false, "chat_template_kwargs": map[string]bool{"enable_thinking": false},
	})
	if err != nil {
		return Inference{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Inference{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		return Inference{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return Inference{}, fmt.Errorf("inference status %d", res.StatusCode)
	}
	var reply struct {
		Fingerprint string `json:"system_fingerprint"`
		Choices     []struct {
			Message struct{ Content string }
			Stop    string `json:"finish_reason"`
		}
		Usage struct {
			Prompt   int `json:"prompt_tokens"`
			Produced int `json:"completion_tokens"`
		}
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply); err != nil {
		return Inference{}, err
	}
	out := Inference{Build: reply.Fingerprint, Prompt: reply.Usage.Prompt, Produced: reply.Usage.Produced}
	if len(reply.Choices) != 1 || reply.Choices[0].Stop != "stop" {
		return out, errors.New("incomplete choice")
	}
	c := strings.TrimSpace(reply.Choices[0].Message.Content)
	if len(c) != 1 || !strings.Contains("ABC", c) {
		return out, errors.New("not one of the offered actions")
	}
	out.Choice = c
	return out, nil
}
