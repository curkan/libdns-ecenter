// Package ecenter реализует интерфейсы libdns поверх Edge-Center DNS API.
//
// Покрывает: GetRecords, AppendRecords, SetRecords, DeleteRecords.
//
// Edge-Center оперирует RRSet (набор значений с общим именем/типом/TTL),
// поэтому методы libdns внутри собирают входящие записи в RRSets и применяют
// одну операцию на каждый RRSet — иначе пришлось бы делать GET-merge-PUT
// на каждое значение, что и медленно, и провоцирует гонки.
package ecenter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

const (
	defaultDNSAPIURL = "https://api.edgecenter.ru/dns"
	defaultTimeout   = 30 * time.Second
	defaultTTL       = 300 // секунды; используется если у входящей libdns.Record TTL == 0.
)

// Provider реализует интерфейсы libdns поверх Edge-Center DNS API.
//
// Поля APIToken и APIURL экспортируются для совместимости с механизмом
// конфигурирования Caddy (caddy.Provisioner подставляет значения через JSON).
type Provider struct {
	// APIToken — Edge-Center API key. Обязательно.
	APIToken string `json:"api_token,omitempty"`

	// APIURL переопределяет базовый URL DNS API.
	// По умолчанию https://api.edgecenter.ru/dns.
	APIURL string `json:"api_url,omitempty"`

	// HTTPClient позволяет подменить http.Client (например, в тестах).
	// Если nil — создаётся клиент с таймаутом по умолчанию.
	HTTPClient *http.Client `json:"-"`

	once sync.Once
	// mu защищает от гонок при параллельных GET-merge-PUT в AppendRecords/DeleteRecords.
	// Edge-Center API не атомарен на уровне отдельных значений в RRSet,
	// поэтому конкурентные модификации одного и того же RRSet могут терять данные.
	mu sync.Mutex
}

// httpClient возвращает закэшированный *http.Client.
func (p *Provider) httpClient() *http.Client {
	p.once.Do(func() {
		if p.HTTPClient == nil {
			p.HTTPClient = &http.Client{Timeout: defaultTimeout}
		}
	})
	return p.HTTPClient
}

// baseURL возвращает базовый URL DNS API (без trailing slash).
func (p *Provider) baseURL() string {
	if p.APIURL != "" {
		return strings.TrimRight(p.APIURL, "/")
	}
	return defaultDNSAPIURL
}

// ---------- libdns.RecordGetter ----------

// GetRecords возвращает все записи зоны (раскрытые из RRSet в плоский список).
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	zoneName := strings.TrimSuffix(zone, ".")
	rrsets, err := p.listRRSets(ctx, zoneName)
	if err != nil {
		return nil, err
	}
	return rrsetsToRecords(rrsets, zoneName), nil
}

// ---------- libdns.RecordAppender ----------

// AppendRecords добавляет записи к зоне. Существующие записи не перезаписываются
// — при конфликте (RRSet с таким именем/типом уже есть) выполняется merge:
// текущий RRSet считывается, добавляются новые значения (с дедупликацией) и
// делается PUT целиком.
//
// Это критично для ACME-сценария wildcard + apex: certbot/caddy создают
// _acme-challenge.example.com TXT дважды с разными значениями, и без merge
// второй вызов перезаписал бы первый.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	zoneName := strings.TrimSuffix(zone, ".")
	groups := groupByNameAndType(records, zoneName)

	added := make([]libdns.Record, 0, len(records))
	for key, recs := range groups {
		payload := buildRRSet(recs)

		// Сначала пробуем POST.
		err := p.createRRSet(ctx, zoneName, key.fqdn, key.rtype, payload)
		switch {
		case err == nil:
			added = append(added, recs...)
		case errors.Is(err, ErrConflict):
			// RRSet уже существует — merge.
			merged, mergeErr := p.mergeRRSet(ctx, zoneName, key.fqdn, key.rtype, recs)
			if mergeErr != nil {
				return added, mergeErr
			}
			if err := p.updateRRSet(ctx, zoneName, key.fqdn, key.rtype, merged); err != nil {
				return added, err
			}
			added = append(added, recs...)
		default:
			return added, err
		}
	}
	return added, nil
}

// mergeRRSet считывает существующий RRSet и возвращает новый payload, в котором
// исходные значения сохранены, а новые добавлены без дублей. TTL берётся
// максимальный из входящих и существующего (наиболее «безопасный» выбор).
func (p *Provider) mergeRRSet(ctx context.Context, zoneName, fqdn, rtype string, incoming []libdns.Record) (rrSet, error) {
	current, err := p.getRRSet(ctx, zoneName, fqdn, rtype)
	if err != nil {
		return rrSet{}, fmt.Errorf("ecenter: fetch current rrset for merge: %w", err)
	}

	existing := make(map[string]struct{}, len(current.ResourceRecords))
	merged := make([]resourceRecord, 0, len(current.ResourceRecords)+len(incoming))
	for _, rr := range current.ResourceRecords {
		merged = append(merged, rr)
		if len(rr.Content) > 0 {
			existing[rr.Content[0]] = struct{}{}
		}
	}

	for _, rec := range incoming {
		rr := rec.RR()
		if _, dup := existing[rr.Data]; dup {
			continue
		}
		merged = append(merged, resourceRecord{Content: []string{rr.Data}, Enabled: true})
		existing[rr.Data] = struct{}{}
	}

	ttl := current.TTL
	for _, rec := range incoming {
		if t := ttlSeconds(rec.RR().TTL); t > ttl {
			ttl = t
		}
	}

	return rrSet{TTL: ttl, ResourceRecords: merged}, nil
}

// ---------- libdns.RecordSetter ----------

// SetRecords заменяет RRSet целиком. Если RRSet с таким именем/типом уже
// существует — он перезаписывается (PUT). Если нет — создаётся (POST).
//
// В отличие от AppendRecords, существующие значения не сохраняются —
// семантика интерфейса libdns.RecordSetter: «выставить, какие записи должны быть».
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	zoneName := strings.TrimSuffix(zone, ".")
	groups := groupByNameAndType(records, zoneName)

	set := make([]libdns.Record, 0, len(records))
	for key, recs := range groups {
		payload := buildRRSet(recs)
		if err := p.updateRRSet(ctx, zoneName, key.fqdn, key.rtype, payload); err != nil {
			if !errors.Is(err, ErrNotFound) {
				return set, err
			}
			// RRSet не существует — создаём.
			if err := p.createRRSet(ctx, zoneName, key.fqdn, key.rtype, payload); err != nil {
				return set, err
			}
		}
		set = append(set, recs...)
	}
	return set, nil
}

// ---------- libdns.RecordDeleter ----------

// DeleteRecords удаляет указанные записи. Семантика:
//
//   - если в RRSet остаются другие значения после удаления переданных —
//     RRSet переписывается с оставшимися значениями (PUT);
//   - если все значения RRSet удалены — RRSet удаляется целиком (DELETE);
//   - если RRSet/зона не существует — ошибка не возвращается (идемпотентность).
//
// Этим этот плагин отличается от Edge-Center certbot-плагина, который
// при cleanup всегда делает DELETE целиком — что некорректно при параллельных
// ACME-выпусках (см. docs-for-caddy-plugin/07-txt-record-flow.md, замечание про bug).
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	zoneName := strings.TrimSuffix(zone, ".")
	groups := groupByNameAndType(records, zoneName)

	deleted := make([]libdns.Record, 0, len(records))
	for key, recs := range groups {
		current, err := p.getRRSet(ctx, zoneName, key.fqdn, key.rtype)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				// Уже нет — считаем удалённым.
				deleted = append(deleted, recs...)
				continue
			}
			return deleted, err
		}

		toDelete := make(map[string]struct{}, len(recs))
		for _, r := range recs {
			toDelete[r.RR().Data] = struct{}{}
		}

		remaining := make([]resourceRecord, 0, len(current.ResourceRecords))
		for _, rr := range current.ResourceRecords {
			if len(rr.Content) > 0 {
				if _, drop := toDelete[rr.Content[0]]; drop {
					continue
				}
			}
			remaining = append(remaining, rr)
		}

		switch {
		case len(remaining) == 0:
			// Все значения удалены — удаляем RRSet целиком.
			if err := p.deleteRRSet(ctx, zoneName, key.fqdn, key.rtype); err != nil && !errors.Is(err, ErrNotFound) {
				return deleted, err
			}
		case len(remaining) == len(current.ResourceRecords):
			// Ничего удалять не пришлось (запрошенных значений в RRSet не было).
			// Это нормально для повторных cleanup-ов; ничего не делаем.
		default:
			// Часть значений ушла — обновляем RRSet оставшимися.
			payload := rrSet{TTL: current.TTL, ResourceRecords: remaining}
			if err := p.updateRRSet(ctx, zoneName, key.fqdn, key.rtype, payload); err != nil {
				return deleted, err
			}
		}
		deleted = append(deleted, recs...)
	}
	return deleted, nil
}

// ---------- helpers ----------

// rrsetKey — ключ для группировки libdns.Record в RRSets.
type rrsetKey struct {
	fqdn  string // полное имя записи (для URL Edge-Center)
	rtype string
}

// groupByNameAndType группирует входящие libdns.Record по (полное имя, тип).
// Имя в RR — относительное к зоне; для URL EC нужен FQDN.
func groupByNameAndType(records []libdns.Record, zoneName string) map[rrsetKey][]libdns.Record {
	groups := make(map[rrsetKey][]libdns.Record)
	for _, r := range records {
		rr := r.RR()
		key := rrsetKey{
			fqdn:  absoluteName(rr.Name, zoneName),
			rtype: rr.Type,
		}
		groups[key] = append(groups[key], r)
	}
	return groups
}

// absoluteName превращает относительное имя записи в FQDN (без trailing dot).
//
//	("_acme-challenge", "example.com") → "_acme-challenge.example.com"
//	("@", "example.com")               → "example.com"
//	("example.com", "example.com")     → "example.com"   (уже абсолютное)
func absoluteName(name, zoneName string) string {
	zoneName = strings.TrimSuffix(zoneName, ".")
	switch {
	case name == "" || name == "@":
		return zoneName
	case strings.HasSuffix(name, "."+zoneName) || name == zoneName:
		return strings.TrimSuffix(name, ".")
	default:
		return name + "." + zoneName
	}
}

// relativeName — обратная операция: из FQDN делает имя, относительное к зоне.
//
//	("_acme-challenge.example.com", "example.com") → "_acme-challenge"
//	("example.com", "example.com")                 → "@"
func relativeName(fqdn, zoneName string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	zoneName = strings.TrimSuffix(zoneName, ".")
	if fqdn == zoneName {
		return "@"
	}
	if strings.HasSuffix(fqdn, "."+zoneName) {
		return strings.TrimSuffix(fqdn, "."+zoneName)
	}
	return fqdn
}

// buildRRSet формирует payload RRSet из набора libdns.Record.
// Все записи в группе должны иметь одинаковые имя и тип (предполагается).
// TTL берётся максимальный среди входящих, при отсутствии — defaultTTL.
func buildRRSet(records []libdns.Record) rrSet {
	rrs := make([]resourceRecord, 0, len(records))
	ttl := 0
	seen := make(map[string]struct{}, len(records))
	for _, r := range records {
		rr := r.RR()
		if _, dup := seen[rr.Data]; dup {
			continue
		}
		seen[rr.Data] = struct{}{}
		rrs = append(rrs, resourceRecord{Content: []string{rr.Data}, Enabled: true})
		if t := ttlSeconds(rr.TTL); t > ttl {
			ttl = t
		}
	}
	if ttl == 0 {
		ttl = defaultTTL
	}
	return rrSet{TTL: ttl, ResourceRecords: rrs}
}

// rrsetsToRecords раскрывает список RRSet в плоский список libdns.Record.
// Каждый элемент content[] становится отдельной libdns.Record.
//
// Возвращаются конкретные типы (libdns.TXT, libdns.Address, libdns.CNAME, ...)
// через RR.Parse(); если тип не распознан или значение не парсится —
// возвращается opaque libdns.RR (это допустимо документацией libdns v1.x).
func rrsetsToRecords(rrsets []rrSet, zoneName string) []libdns.Record {
	out := make([]libdns.Record, 0, len(rrsets))
	for _, rs := range rrsets {
		name := relativeName(rs.Name, zoneName)
		ttl := time.Duration(rs.TTL) * time.Second
		for _, rr := range rs.ResourceRecords {
			for _, c := range rr.Content {
				raw := libdns.RR{
					Type: rs.Type,
					Name: name,
					Data: c,
					TTL:  ttl,
				}
				if parsed, err := raw.Parse(); err == nil {
					out = append(out, parsed)
				} else {
					out = append(out, raw)
				}
			}
		}
	}
	return out
}

// ttlSeconds приводит time.Duration к секундам (как ожидает API EC).
func ttlSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int(d.Round(time.Second) / time.Second)
}

// Interface guards — проверка, что Provider реализует все нужные интерфейсы libdns.
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
