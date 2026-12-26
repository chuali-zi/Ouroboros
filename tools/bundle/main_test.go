package main

import "testing"

func TestExecutableName(t *testing.T) {
	if executable("windows-arm64") != "ouroboros.exe" || executable("darwin-arm64") != "ouroboros" {
		t.Fatal("executable name")
	}
}
