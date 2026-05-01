package ecenter

import (
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestAbsoluteName(t *testing.T) {
	cases := []struct {
		name, zone, want string
	}{
		{"_acme-challenge", "example.com", "_acme-challenge.example.com"},
		{"@", "example.com", "example.com"},
		{"", "example.com", "example.com"},
		{"example.com", "example.com", "example.com"},
		{"foo.example.com", "example.com", "foo.example.com"},
		// trailing dot в зоне нормализуется
		{"_acme-challenge", "example.com.", "_acme-challenge.example.com"},
	}
	for _, c := range cases {
		if got := absoluteName(c.name, c.zone); got != c.want {
			t.Errorf("absoluteName(%q,%q) = %q, want %q", c.name, c.zone, got, c.want)
		}
	}
}

func TestRelativeName(t *testing.T) {
	cases := []struct {
		fqdn, zone, want string
	}{
		{"_acme-challenge.example.com", "example.com", "_acme-challenge"},
		{"example.com", "example.com", "@"},
		{"example.com.", "example.com.", "@"},
		{"foo.bar.example.com", "example.com", "foo.bar"},
		// Если FQDN не относится к зоне — возвращается как есть (защита от мусора).
		{"other.com", "example.com", "other.com"},
	}
	for _, c := range cases {
		if got := relativeName(c.fqdn, c.zone); got != c.want {
			t.Errorf("relativeName(%q,%q) = %q, want %q", c.fqdn, c.zone, got, c.want)
		}
	}
}

func TestBuildRRSet_Dedup(t *testing.T) {
	records := []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "a", TTL: 60 * time.Second},
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "a", TTL: 60 * time.Second}, // дубль
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "b", TTL: 120 * time.Second},
	}
	got := buildRRSet(records)

	if got.TTL != 120 {
		t.Errorf("TTL = %d, want 120 (max)", got.TTL)
	}
	if len(got.ResourceRecords) != 2 {
		t.Fatalf("ResourceRecords len = %d, want 2 (after dedup)", len(got.ResourceRecords))
	}
	if got.ResourceRecords[0].Content[0] != "a" || got.ResourceRecords[1].Content[0] != "b" {
		t.Errorf("contents = %v, want [a b]", got.ResourceRecords)
	}
	for _, rr := range got.ResourceRecords {
		if !rr.Enabled {
			t.Errorf("Enabled = false, want true")
		}
	}
}

func TestBuildRRSet_DefaultTTLWhenZero(t *testing.T) {
	records := []libdns.Record{
		libdns.RR{Type: "TXT", Name: "x", Data: "v"}, // TTL = 0
	}
	got := buildRRSet(records)
	if got.TTL != defaultTTL {
		t.Errorf("TTL = %d, want %d", got.TTL, defaultTTL)
	}
}

func TestGroupByNameAndType(t *testing.T) {
	records := []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "a"},
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "b"},
		libdns.RR{Type: "A", Name: "@", Data: "1.2.3.4"},
		libdns.RR{Type: "TXT", Name: "_acme-challenge.foo", Data: "c"},
	}
	groups := groupByNameAndType(records, "example.com")

	if len(groups) != 3 {
		t.Errorf("groups count = %d, want 3", len(groups))
	}
	if got := groups[rrsetKey{fqdn: "_acme-challenge.example.com", rtype: "TXT"}]; len(got) != 2 {
		t.Errorf("expected 2 TXT records for _acme-challenge, got %d", len(got))
	}
	if got := groups[rrsetKey{fqdn: "example.com", rtype: "A"}]; len(got) != 1 {
		t.Errorf("expected 1 A record for apex, got %d", len(got))
	}
}

func TestTTLSeconds(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want int
	}{
		{0, 0},
		{-time.Second, 0},
		{time.Second, 1},
		{300 * time.Second, 300},
		{500 * time.Millisecond, 1}, // округление
	}
	for _, c := range cases {
		if got := ttlSeconds(c.in); got != c.want {
			t.Errorf("ttlSeconds(%v) = %d, want %d", c.in, got, c.want)
		}
	}
}
