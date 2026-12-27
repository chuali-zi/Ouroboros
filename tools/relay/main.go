// Command relay reads a bounded list of local container moves on stdin.
// It has no listener, configuration file or HTTP dependency.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/tools/relay/stock"
)

type result struct {
	Status stock.Status `json:"status"`
	stock.View
	Receipt *stock.Receipt `json:"receipt,omitempty"`
}

func number(s string, bits int) (uint64, bool) {
	n, e := strconv.ParseUint(s, 10, bits)
	return n, e == nil
}

func apply(b *stock.Book, line string) (stock.Receipt, stock.Status) {
	fields := strings.Fields(line)
	switch len(fields) {
	case 1:
		switch fields[0] {
		case "view":
			return stock.Receipt{}, b.View().Phase
		case "stop":
			return stock.Receipt{}, b.Stop()
		}
	case 2:
		if step, ok := number(fields[1], 32); fields[0] == "read" && ok {
			return b.Get(uint32(step))
		}
	case 3:
		step, s := number(fields[0], 32)
		from, f := number(fields[1], 8)
		units, u := number(fields[2], 8)
		if s && f && u {
			return b.Move(stock.Order{Step: uint32(step), From: uint8(from), Units: uint8(units)})
		}
	}
	return stock.Receipt{}, stock.Invalid
}

func run(in io.Reader, out io.Writer, limit int) error {
	if limit < 1 || limit > stock.MaxSteps {
		return errors.New("limit must be in 1..1000000")
	}
	b, err := stock.New(uint32(limit))
	if err != nil {
		return err
	}
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 128), 128)
	enc := json.NewEncoder(out)
	// Give a full session room for replays and inspection without
	// accepting an unbounded stream of malformed commands.
	remaining := 2*limit + 32
	for scan.Scan() {
		if remaining == 0 {
			return errors.New("input line budget reached")
		}
		remaining--
		r, code := apply(&b, scan.Text())
		v := result{Status: code, View: b.View()}
		if r.Step != 0 {
			v.Receipt = &r
		}
		if err = enc.Encode(v); err != nil {
			return err
		}
	}
	return scan.Err()
}

func main() {
	limit := flag.Int("limit", 32, "maximum accepted moves (1..1000000)")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "relay [-limit N] < local-orders.txt\nOne line per action: view | STEP FROM UNITS | read STEP | stop. Stations 0..3.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout, *limit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
