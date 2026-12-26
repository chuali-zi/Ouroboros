package main

import (
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

func TestProjectionAndSequence(t *testing.T) {
	d := harness.Document{ID: "left", Type: "transfer", Ticket: "W", Batch: "B", Receipt: "R", Input: "entry", Output: "out", Peer: "right",
		Asset: "line", Subject: "initial", Sender: "first", Receiver: "second", Hop: 1, Before: 6, Added: 2, After: 8}
	other := d
	other.ID, other.Ticket, other.Batch, other.Receipt, other.Peer, other.Output, other.Input, other.Type = "right", "W2", "B2", "R2", "left", "out2", "entry2", "verification"
	if project(d) != project(other) {
		t.Fatal("unwanted identifiers")
	}
	var row [depth]fact
	for i := range row {
		d.Hop = i + 1
		row[i] = project(d)
	}
	var p distribution
	p.add(row)
	p.add(row)
	if len(p.paths) != 1 || len(p.stations) != 24 || len(p.plain) != 1 || row[0].Hop != 1 {
		t.Fatal("wrong normalization")
	}
	row[0].Asset = "another line"
	p.add(row)
	row[0], row[1] = row[1], row[0]
	p.add(row)
	if len(p.paths) != 3 || len(p.plain) != 2 {
		t.Fatal("ignoring facts or order")
	}
}

func TestContinuity(t *testing.T) {
	source := harness.Item{ID: "W", Batch: "B", Asset: "line"}
	prior := harness.Document{ID: "old", Output: "count1", Receiver: "store", Next: "left", After: 5}
	d := harness.Document{ID: "left", Type: "transfer", Ticket: "W", Batch: "B", Receipt: "R", Input: "count1", Output: "count2", Peer: "right", Prior: "old", Next: "next",
		Asset: "line", Subject: "follow", Sender: "store", Receiver: "second", Hop: 2, Before: 5, Added: 2, After: 7}
	peer := d
	peer.ID, peer.Type, peer.Peer = "right", "verification", "left"
	valid := func() bool { return verify(d, peer, &prior, source, "R", "R", "follow", 2) == nil }
	if !valid() {
		t.Fatal("valid chain rejected")
	}
	prior.After++
	if valid() {
		t.Fatal("discontinuous count")
	}
	prior.After--
	peer.Receiver = "third"
	if valid() {
		t.Fatal("mismatched peer")
	}
	peer.Receiver = d.Receiver
	d.Next, peer.Next = "", ""
	if valid() {
		t.Fatal("early end")
	}
}
