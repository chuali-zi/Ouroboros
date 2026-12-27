package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Confirm rejection at the CLI boundary, outside the in-session status
// protocol. A rejection cannot emit a normal result for the extra input.
func rejected(ctx context.Context, binary string, p scenario, limit int, input string, accepted [][]byte) error {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, binary, "-scenario", p.path, "-limit", strconv.Itoa(limit))
	cmd.Stdin = strings.NewReader(input)
	data, err := cmd.Output()
	var failure *exec.ExitError
	if !errors.As(err, &failure) || failure.ExitCode() <= 0 || len(failure.Stderr) == 0 {
		return fmt.Errorf("expected explicit rejection (limit %d, input %d bytes), got %v", limit, len(input), err)
	}
	for i, want := range accepted {
		got, remaining, ok := bytes.Cut(data, []byte{'\n'})
		if !ok || !sameReply(got, want) {
			return fmt.Errorf("reply before rejection differs at %d", i+1)
		}
		data = remaining
	}
	if len(data) != 0 {
		return errors.New("extra output on rejection")
	}
	return nil
}

func limits(ctx context.Context, binary string, p scenario) error {
	const highest = 1000000
	big := begin(p, highest)
	big.stop()
	if err := big.run(ctx, binary); err != nil {
		return err
	}
	for _, n := range []int{0, highest + 1} {
		if err := rejected(ctx, binary, p, n, "plan\n", nil); err != nil {
			return err
		}
	}
	s := begin(p, 1)
	padded := strings.Repeat(" ", 92) + "view"
	s.expect(padded, "ok", 0)
	s.decide(1, false)
	s.expect("2 1 advance", "exhausted", 0)
	for len(s.want) < 3*s.limit+32 {
		s.expect("view", "ok", 0)
	}
	if err := s.run(ctx, binary); err != nil {
		return err
	}
	if err := rejected(ctx, binary, p, 1, s.input.String()+"view\n", s.want); err != nil {
		return err
	}
	return rejected(ctx, binary, p, 1, " "+padded+"\n", nil)
}
