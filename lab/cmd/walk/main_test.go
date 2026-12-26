package main

import (
	"testing"
	"time"
)

func TestNearestRank(t *testing.T) {
	var h histogram
	if h.quant(50) != 0 {
		t.Fatal("empty")
	}
	for i := 0; i < 100; i++ {
		h.add(time.Duration(i)*time.Microsecond, 0)
	}
	if h.quant(50) != 50 || h.quant(95) != 100 || h.quant(99) != 100 || h.Peak != 99 {
		t.Fatal("boundaries")
	}
	h.add(time.Second, 0)
	if h.quant(99) != 100 || h.quant(100) != -1 || h.Peak != 1000000 {
		t.Fatal("overflow")
	}
}
