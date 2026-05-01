package ecenter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestNormalizeFQDN(t *testing.T) {
	cases := map[string]string{
		"example.com":     "example.com",
		"example.com.":    "example.com",
		"*.example.com":   "example.com",
		"*.example.com.":  "example.com",
		"foo.example.com": "foo.example.com",
		"":                "",
	}
	for in, want := range cases {
		if got := normalizeFQDN(in); got != want {
			t.Errorf("normalizeFQDN(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestZoneGuesses(t *testing.T) {
	cases := []struct {
		fqdn string
		want []string
	}{
		{
			fqdn: "foo.bar.example.com",
			want: []string{"foo.bar.example.com", "bar.example.com", "example.com"},
		},
		{
			fqdn: "example.com",
			want: []string{"example.com"},
		},
		{
			fqdn: "com",
			want: nil,
		},
		{
			fqdn: "",
			want: nil,
		},
		{
			// Не делаем PSL-логики: для co.uk вернёт оба уровня —
			// findZone проверит, какой из них реально существует у клиента.
			fqdn: "site.example.co.uk",
			want: []string{"site.example.co.uk", "example.co.uk", "co.uk"},
		},
	}
	for _, c := range cases {
		got := zoneGuesses(c.fqdn)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("zoneGuesses(%q) = %v, want %v", c.fqdn, got, c.want)
		}
	}
}

func TestFindZone_PicksFirstExisting(t *testing.T) {
	// Сервер отвечает 200 только на /v2/zones/example.com,
	// 404 на foo.bar.example.com и bar.example.com.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/zones/example.com":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"example.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	p := &Provider{APIToken: "tok", APIURL: ts.URL}
	zone, err := p.findZone(context.Background(), "foo.bar.example.com")
	if err != nil {
		t.Fatalf("findZone: %v", err)
	}
	if zone != "example.com" {
		t.Errorf("zone = %q, want example.com", zone)
	}
}

func TestFindZone_StripsWildcardAndDot(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/zones/example.com" {
			_, _ = w.Write([]byte(`{"name":"example.com"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	p := &Provider{APIToken: "tok", APIURL: ts.URL}
	zone, err := p.findZone(context.Background(), "*.example.com.")
	if err != nil {
		t.Fatalf("findZone: %v", err)
	}
	if zone != "example.com" {
		t.Errorf("zone = %q, want example.com", zone)
	}
}

func TestFindZone_NoneFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()

	p := &Provider{APIToken: "tok", APIURL: ts.URL}
	if _, err := p.findZone(context.Background(), "foo.bar.example.com"); err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestFindZone_PropagatesNonNotFoundErrors(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer ts.Close()

	p := &Provider{APIToken: "tok", APIURL: ts.URL}
	_, err := p.findZone(context.Background(), "foo.example.com")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}
