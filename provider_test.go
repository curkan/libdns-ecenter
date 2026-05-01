package ecenter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// mockServer — простой in-memory Edge-Center DNS API. Используется во всех тестах ниже.
//
// Эмулируемые эндпоинты:
//
//	GET    /v2/zones/{zone}                       → 200 / 404
//	GET    /v2/zones/{zone}/rrsets?all=true       → 200 (rrsets[])
//	GET    /v2/zones/{zone}/{name}/{type}         → 200 / 404
//	POST   /v2/zones/{zone}/{name}/{type}         → 201 / 409 (если уже есть)
//	PUT    /v2/zones/{zone}/{name}/{type}         → 200 / 404
//	DELETE /v2/zones/{zone}/{name}/{type}         → 204 / 404
type mockServer struct {
	mu      sync.Mutex
	zones   map[string]bool                // существующие зоны
	rrsets  map[string]rrSet               // ключ: zone|name|type
	calls   []recordedCall                 // для ассертов на тело запросов
	respond map[string]http.HandlerFunc    // переопределение конкретных путей (для негативных кейсов)
	authHdr string                         // ожидаемое значение Authorization header
}

type recordedCall struct {
	Method string
	Path   string
	Body   []byte
}

func newMock(t *testing.T) (*mockServer, *httptest.Server) {
	t.Helper()
	m := &mockServer{
		zones:   map[string]bool{"example.com": true},
		rrsets:  map[string]rrSet{},
		respond: map[string]http.HandlerFunc{},
		authHdr: "APIKey test-token",
	}
	ts := httptest.NewServer(m)
	t.Cleanup(ts.Close)
	return m, ts
}

func rrsetKeyOf(zone, name, rtype string) string {
	return zone + "|" + name + "|" + rtype
}

func (m *mockServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Запись запроса для ассертов.
	body, _ := io.ReadAll(r.Body)
	m.calls = append(m.calls, recordedCall{Method: r.Method, Path: r.URL.Path, Body: body})

	// Проверка auth-заголовка.
	if got := r.Header.Get("Authorization"); got != m.authHdr {
		http.Error(w, fmt.Sprintf("bad auth: %q", got), http.StatusUnauthorized)
		return
	}

	// Переопределённые пути.
	if h, ok := m.respond[r.Method+" "+r.URL.Path]; ok {
		h(w, r)
		return
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	// /v2/zones[/zone[/...]]
	if len(parts) < 2 || parts[0] != "v2" || parts[1] != "zones" {
		http.NotFound(w, r)
		return
	}

	switch len(parts) {
	case 3:
		// /v2/zones/{zone} → метаинфо
		zone := parts[2]
		if !m.zones[zone] {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"name": zone})

	case 4:
		// /v2/zones/{zone}/rrsets → список
		zone := parts[2]
		if parts[3] != "rrsets" {
			http.NotFound(w, r)
			return
		}
		if !m.zones[zone] {
			http.NotFound(w, r)
			return
		}
		var list []rrSet
		prefix := zone + "|"
		for k, v := range m.rrsets {
			if strings.HasPrefix(k, prefix) {
				list = append(list, v)
			}
		}
		_ = json.NewEncoder(w).Encode(rrSetsResponse{RRSets: list})

	case 5:
		// /v2/zones/{zone}/{name}/{type}
		zone, name, rtype := parts[2], parts[3], parts[4]
		key := rrsetKeyOf(zone, name, rtype)
		switch r.Method {
		case http.MethodGet:
			rs, ok := m.rrsets[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rs)
		case http.MethodPost:
			if _, ok := m.rrsets[key]; ok {
				http.Error(w, "already exists", http.StatusConflict)
				return
			}
			var rs rrSet
			if err := json.Unmarshal(body, &rs); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rs.Name = name
			rs.Type = rtype
			m.rrsets[key] = rs
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			if _, ok := m.rrsets[key]; !ok {
				http.NotFound(w, r)
				return
			}
			var rs rrSet
			if err := json.Unmarshal(body, &rs); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rs.Name = name
			rs.Type = rtype
			m.rrsets[key] = rs
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			if _, ok := m.rrsets[key]; !ok {
				http.NotFound(w, r)
				return
			}
			delete(m.rrsets, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	default:
		http.NotFound(w, r)
	}
}

// providerWith создаёт Provider, бьющий в mock-сервер.
func providerWith(ts *httptest.Server) *Provider {
	return &Provider{APIToken: "test-token", APIURL: ts.URL}
}

// ---------- AppendRecords ----------

func TestAppendRecords_HappyPath(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	added, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "abc", TTL: 60 * time.Second},
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("added len = %d, want 1", len(added))
	}

	rs, ok := m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")]
	if !ok {
		t.Fatal("RRSet not created")
	}
	if rs.TTL != 60 {
		t.Errorf("TTL = %d, want 60", rs.TTL)
	}
	if len(rs.ResourceRecords) != 1 || rs.ResourceRecords[0].Content[0] != "abc" {
		t.Errorf("RRSet = %+v", rs)
	}
}

// TestAppendRecords_MergeOn409 — главный тест. Проверяет, что при 409
// плагин не падает, а считывает существующий RRSet и объединяет значения.
// Это тот сценарий, ради которого добавлена ветка merge.
func TestAppendRecords_MergeOn409_NoDuplicates(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	// Предзаполняем RRSet — как будто apex-челлендж уже создан.
	m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")] = rrSet{
		Name: "_acme-challenge.example.com",
		Type: "TXT",
		TTL:  300,
		ResourceRecords: []resourceRecord{
			{Content: []string{"existing-value"}, Enabled: true},
		},
	}

	// Теперь добавляем второе значение (wildcard-челлендж) + дубль (должен быть отфильтрован).
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "new-value", TTL: 300 * time.Second},
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "existing-value"}, // дубль
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}

	rs := m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")]
	if len(rs.ResourceRecords) != 2 {
		t.Fatalf("ResourceRecords len = %d, want 2 (existing + new, без дублей)", len(rs.ResourceRecords))
	}
	got := []string{rs.ResourceRecords[0].Content[0], rs.ResourceRecords[1].Content[0]}
	if got[0] != "existing-value" || got[1] != "new-value" {
		t.Errorf("contents = %v, want [existing-value new-value]", got)
	}

	// Проверим последовательность вызовов: POST → 409, GET, PUT.
	methods := callMethods(m.calls, "/v2/zones/example.com/_acme-challenge.example.com/TXT")
	want := []string{"POST", "GET", "PUT"}
	if !equalStrings(methods, want) {
		t.Errorf("call sequence = %v, want %v", methods, want)
	}
}

func TestAppendRecords_MergeOn409_TTLTakesMax(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")] = rrSet{
		Name: "x.example.com", Type: "TXT", TTL: 60,
		ResourceRecords: []resourceRecord{{Content: []string{"a"}, Enabled: true}},
	}

	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "x", Data: "b", TTL: 600 * time.Second},
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if got := m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")].TTL; got != 600 {
		t.Errorf("TTL after merge = %d, want 600 (max)", got)
	}
}

// ---------- SetRecords ----------

func TestSetRecords_OverwritesExisting(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")] = rrSet{
		Name: "x.example.com", Type: "TXT", TTL: 60,
		ResourceRecords: []resourceRecord{{Content: []string{"old"}, Enabled: true}},
	}

	_, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "x", Data: "fresh", TTL: 120 * time.Second},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}

	rs := m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")]
	if len(rs.ResourceRecords) != 1 || rs.ResourceRecords[0].Content[0] != "fresh" {
		t.Errorf("RRSet after Set = %+v, want only [fresh]", rs.ResourceRecords)
	}
	if rs.TTL != 120 {
		t.Errorf("TTL = %d, want 120", rs.TTL)
	}
}

func TestSetRecords_CreatesIfMissing(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	_, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "new", Data: "v"},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if _, ok := m.rrsets[rrsetKeyOf("example.com", "new.example.com", "TXT")]; !ok {
		t.Error("RRSet was not created")
	}
}

// ---------- DeleteRecords ----------

// TestDeleteRecords_PartialRRSet — проверяет, что при удалении одного значения
// из мульти-значного RRSet удаляется только своё, а остальные сохраняются.
// Этим плагин отличается от Edge-Center certbot-плагина (где DELETE сносит всё).
func TestDeleteRecords_PartialRRSet(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")] = rrSet{
		Name: "_acme-challenge.example.com", Type: "TXT", TTL: 300,
		ResourceRecords: []resourceRecord{
			{Content: []string{"keep-me"}, Enabled: true},
			{Content: []string{"delete-me"}, Enabled: true},
		},
	}

	_, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "_acme-challenge", Data: "delete-me"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}

	rs := m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")]
	if len(rs.ResourceRecords) != 1 || rs.ResourceRecords[0].Content[0] != "keep-me" {
		t.Errorf("RRSet after Delete = %+v, want only [keep-me]", rs.ResourceRecords)
	}

	// Главное: не было DELETE — было только GET + PUT.
	methods := callMethods(m.calls, "/v2/zones/example.com/_acme-challenge.example.com/TXT")
	want := []string{"GET", "PUT"}
	if !equalStrings(methods, want) {
		t.Errorf("call sequence = %v, want %v (must NOT issue DELETE on partial)", methods, want)
	}
}

func TestDeleteRecords_LastValueRemovesRRSet(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")] = rrSet{
		Name: "x.example.com", Type: "TXT", TTL: 60,
		ResourceRecords: []resourceRecord{{Content: []string{"only"}, Enabled: true}},
	}

	_, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "x", Data: "only"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if _, ok := m.rrsets[rrsetKeyOf("example.com", "x.example.com", "TXT")]; ok {
		t.Error("RRSet should be deleted when no values remain")
	}
}

func TestDeleteRecords_NotFound_Idempotent(t *testing.T) {
	_, ts := newMock(t)
	p := providerWith(ts)

	deleted, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Type: "TXT", Name: "ghost", Data: "anything"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords on missing: %v (must be idempotent)", err)
	}
	if len(deleted) != 1 {
		t.Errorf("deleted len = %d, want 1 (treated as already gone)", len(deleted))
	}
}

// ---------- GetRecords ----------

func TestGetRecords(t *testing.T) {
	m, ts := newMock(t)
	p := providerWith(ts)

	m.rrsets[rrsetKeyOf("example.com", "_acme-challenge.example.com", "TXT")] = rrSet{
		Name: "_acme-challenge.example.com", Type: "TXT", TTL: 300,
		ResourceRecords: []resourceRecord{
			{Content: []string{"v1"}, Enabled: true},
			{Content: []string{"v2"}, Enabled: true},
		},
	}
	m.rrsets[rrsetKeyOf("example.com", "example.com", "A")] = rrSet{
		Name: "example.com", Type: "A", TTL: 60,
		ResourceRecords: []resourceRecord{{Content: []string{"1.2.3.4"}, Enabled: true}},
	}

	records, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(records) != 3 {
		t.Errorf("records count = %d, want 3 (2 TXT values + 1 A)", len(records))
	}
}

// ---------- Auth ----------

func TestAuth_BadToken(t *testing.T) {
	_, ts := newMock(t)
	p := &Provider{APIToken: "wrong", APIURL: ts.URL}

	_, err := p.GetRecords(context.Background(), "example.com.")
	if err == nil {
		t.Fatal("expected error with bad token")
	}
	if !errors.Is(err, ErrUnauthorized) {
		t.Errorf("err = %v, want ErrUnauthorized", err)
	}
}

// ---------- helpers ----------

func callMethods(calls []recordedCall, pathFilter string) []string {
	var out []string
	for _, c := range calls {
		if c.Path == pathFilter {
			out = append(out, c.Method)
		}
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
