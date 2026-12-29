package main

import (
	"testing"
	"time"
)

func TestAdapterRates(t *testing.T) {
	a := adapterSample{1, 2, 100, 200, time.Now()}
	if a.rates(adapterSample{}) != nil {
		t.Fatal("first reading")
	}
	b := adapterSample{1, 2, 8100, 16200, a.at.Add(8 * time.Second)}
	rates := b.rates(a)
	if rates[0] != 1000 || rates[1] != 2000 {
		t.Fatal(rates)
	}
	a.rx = 0xfffffffc
	b.rx = 4
	if b.rates(a)[0] != 1 {
		t.Fatal("counter wrap")
	}
	b.index = 3
	if b.rates(a) != nil {
		t.Fatal("switched adapter")
	}
	b.index = a.index
	b.changed++
	if b.rates(a) != nil {
		t.Fatal("interface reset")
	}
	b.changed = a.changed
	b.at = a.at.Add(time.Minute)
	if b.rates(a) != nil {
		t.Fatal("stale sample")
	}
}
