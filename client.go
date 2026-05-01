package ecenter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// doJSON выполняет HTTP-запрос с JSON-телом и десериализует ответ.
// Маппинг кодов:
//
//	200/201/204 → nil (если out != nil — десериализуется тело)
//	401/403     → ErrUnauthorized
//	404         → ErrNotFound
//	409         → ErrConflict
//	прочие 4xx/5xx → ErrAPI
//
// Все ошибки оборачиваются в *APIError, который через Unwrap отдаёт sentinel.
// Это позволяет звать errors.Is(err, ErrConflict) и одновременно иметь доступ к деталям.
func (p *Provider) doJSON(ctx context.Context, method, path string, body, out any) error {
	endpoint, err := p.urlFor(path)
	if err != nil {
		return err
	}

	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("ecenter: marshal request body: %w", err)
		}
		reqBody = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, reqBody)
	if err != nil {
		return fmt.Errorf("ecenter: build request: %w", err)
	}
	req.Header.Set("Authorization", "APIKey "+p.APIToken)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("ecenter: %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out == nil || len(respBody) == 0 {
			return nil
		}
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("ecenter: decode response: %w", err)
		}
		return nil
	}

	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Method:     method,
		URL:        endpoint,
		Body:       string(respBody),
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		apiErr.Sentinel = ErrUnauthorized
	case http.StatusNotFound:
		apiErr.Sentinel = ErrNotFound
	case http.StatusConflict:
		apiErr.Sentinel = ErrConflict
	default:
		apiErr.Sentinel = ErrAPI
	}
	return apiErr
}

// urlFor строит URL для эндпоинта DNS API. path должен начинаться с "/v2/...".
// Сегменты внутри path должны быть уже PathEscape-нуты вызывающим (см. helper'ы ниже).
func (p *Provider) urlFor(path string) (string, error) {
	base := p.baseURL()
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return "", fmt.Errorf("ecenter: api_url must start with http:// or https://, got %q", base)
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path, nil
}

// pathEscape — маленькая обёртка для удобства.
func pathEscape(s string) string { return url.PathEscape(s) }

// rrsetPath формирует путь к конкретному RRSet:
//
//	/v2/zones/{zone}/{rrset_name}/{type}
func rrsetPath(zoneName, rrsetName, recType string) string {
	return fmt.Sprintf("/v2/zones/%s/%s/%s",
		pathEscape(zoneName), pathEscape(rrsetName), pathEscape(recType))
}

// zonePath формирует путь к зоне: /v2/zones/{zone}.
func zonePath(zoneName string) string {
	return "/v2/zones/" + pathEscape(zoneName)
}

// zoneRRSetsPath: /v2/zones/{zone}/rrsets?all=true
func zoneRRSetsPath(zoneName string) string {
	return "/v2/zones/" + pathEscape(zoneName) + "/rrsets?all=true"
}

// ---------- Низкоуровневые операции с API ----------

// getZone проверяет существование зоны (используется в findZone).
// Возвращает ErrNotFound, если зоны нет.
func (p *Provider) getZone(ctx context.Context, zoneName string) error {
	return p.doJSON(ctx, http.MethodGet, zonePath(zoneName), nil, nil)
}

// listRRSets возвращает все RRSets зоны.
func (p *Provider) listRRSets(ctx context.Context, zoneName string) ([]rrSet, error) {
	var out rrSetsResponse
	if err := p.doJSON(ctx, http.MethodGet, zoneRRSetsPath(zoneName), nil, &out); err != nil {
		return nil, err
	}
	return out.RRSets, nil
}

// getRRSet возвращает один RRSet по имени и типу.
func (p *Provider) getRRSet(ctx context.Context, zoneName, rrsetName, recType string) (*rrSet, error) {
	var out rrSet
	if err := p.doJSON(ctx, http.MethodGet, rrsetPath(zoneName, rrsetName, recType), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// createRRSet создаёт RRSet (POST). Возвращает ErrConflict, если уже существует.
func (p *Provider) createRRSet(ctx context.Context, zoneName, rrsetName, recType string, payload rrSet) error {
	return p.doJSON(ctx, http.MethodPost, rrsetPath(zoneName, rrsetName, recType), payload, nil)
}

// updateRRSet заменяет RRSet целиком (PUT).
func (p *Provider) updateRRSet(ctx context.Context, zoneName, rrsetName, recType string, payload rrSet) error {
	return p.doJSON(ctx, http.MethodPut, rrsetPath(zoneName, rrsetName, recType), payload, nil)
}

// deleteRRSet удаляет весь RRSet целиком (DELETE).
func (p *Provider) deleteRRSet(ctx context.Context, zoneName, rrsetName, recType string) error {
	return p.doJSON(ctx, http.MethodDelete, rrsetPath(zoneName, rrsetName, recType), nil, nil)
}
