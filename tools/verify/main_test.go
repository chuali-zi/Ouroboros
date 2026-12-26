package main

import (
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, trial := range []struct{ a, b, want string }{
		{"same\n", "same\n", ""},
		{"a\n", "a", "line 2"},
		{"same\nbb\n", "same\nab\n", "line 2"},
		{"", "extra\n", "line 1"},
	} {
		err := same("sample", []byte(trial.a), []byte(trial.b))
		if trial.want == "" && err != nil || trial.want != "" && (err == nil || !strings.Contains(err.Error(), trial.want)) {
			t.Fatal(trial, err)
		}
	}
}
