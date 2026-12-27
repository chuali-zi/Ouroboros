package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"reflect"
	"strings"
	"time"
)

// Compare all keys, including explicit zero and false. Canonical output
// has a fast path; an alternative key order still compares semantically.
func sameReply(actual, want []byte) bool {
	if bytes.Equal(actual, want) {
		return true
	}
	var a, b any
	return json.Unmarshal(actual, &a) == nil && json.Unmarshal(want, &b) == nil && reflect.DeepEqual(a, b)
}

func (s *script) run(ctx context.Context, binary string) error {
	if len(s.want) > s.limit*3+32 {
		return errors.New("experiment input exceeds command budget")
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, binary, "-scenario", s.profile.path, "-limit", fmt.Sprint(s.limit))
	cmd.Stdin = strings.NewReader(s.input.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	rd := bufio.NewReaderSize(out, 65536)
	s.size = make([]int, len(s.want))
	for i, want := range s.want {
		line, e := rd.ReadSlice('\n')
		if e != nil {
			return fmt.Errorf("reply %d: %w", i+1, e)
		}
		if !sameReply(line[:len(line)-1], want) {
			return fmt.Errorf("reply %d differs: got %.180s, expected %.180s", i+1, line, want)
		}
		s.size[i] = len(line)
	}
	if _, e = rd.ReadByte(); e != io.EOF {
		return errors.New("extra output or incomplete stream")
	}
	if e = cmd.Wait(); e != nil {
		return e
	}
	if stderr.Len() != 0 {
		return errors.New("unexpected diagnostic from rotation")
	}
	return nil
}
