// Command subsets enumerates complete work orders in two pinned public
// examples. It runs one trusted local command serially, without product imports.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func compare(name string, actual []byte) error {
	saved, e := os.ReadFile(name)
	if e != nil {
		return e
	}
	if !bytes.Equal(saved, actual) {
		return fmt.Errorf("%s differs from measured results", name)
	}
	return nil
}
func save(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, e := f.Write(data)
	return errors.Join(e, f.Close())
}

func run() error {
	runtime.GOMAXPROCS(1)
	name := "renew"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := flag.String("binary", filepath.Join("..", "bin", name), "trusted local renew executable")
	check := flag.Bool("check", false, "recompute and compare both saved reports")
	asCSV := flag.Bool("csv", false, "print the composition counts instead of Markdown")
	saveCSV := flag.String("save-csv", "", "save counts to a new file and print Markdown in the same sweep")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 || toInt(*check)+toInt(*asCSV)+toInt(*saveCSV != "") > 1 {
		return errors.New("use at most one of -check, -csv, -save-csv")
	}
	bin, err := filepath.Abs(*path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var results []result
	var problems []string
	for _, d := range experiments {
		s, e := load(filepath.Join("..", "examples", "adapt"), d)
		if e != nil {
			return e
		}
		r, e := collect(ctx, s, bin)
		if e != nil {
			return e
		}
		results = append(results, r)
		problems = append(problems, r.issues...)
	}
	raw := details(results)
	md := markdown(results, raw)
	if !*check {
		if *saveCSV != "" {
			if e := save(*saveCSV, raw); e != nil {
				return e
			}
		}
		data := md
		if *asCSV {
			data = raw
		}
		if _, e := os.Stdout.Write(data); e != nil {
			return e
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "\n"))
	}
	if *check {
		if e := errors.Join(compare("results/subsets.csv", raw), compare("results/subsets.md", md)); e != nil {
			return e
		}
		fmt.Println("subsets: 1022 subsets matched both reports")
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
