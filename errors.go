package ecenter

import (
	"errors"
	"fmt"
)

// Sentinel errors. Используются вызывающим кодом через errors.Is.
var (
	// ErrNotFound возвращается, когда зона/RRSet не существует (HTTP 404).
	// При DeleteRecords трактуется как «уже удалено» и игнорируется.
	ErrNotFound = errors.New("ecenter: not found")

	// ErrConflict возвращается при HTTP 409 (RRSet уже существует).
	// AppendRecords обрабатывает её как сигнал к merge.
	ErrConflict = errors.New("ecenter: conflict")

	// ErrUnauthorized — невалидный API-токен (HTTP 401/403).
	ErrUnauthorized = errors.New("ecenter: unauthorized")

	// ErrAPI — общая ошибка API (4xx/5xx, кроме обработанных выше).
	ErrAPI = errors.New("ecenter: api error")
)

// APIError — детальная информация об ошибке API.
// Реализует Unwrap, чтобы errors.Is/As работали с sentinel-ами выше.
type APIError struct {
	StatusCode int
	Method     string
	URL        string
	Body       string
	Sentinel   error
}

func (e *APIError) Error() string {
	return fmt.Sprintf("ecenter: %s %s -> %d: %s", e.Method, e.URL, e.StatusCode, e.Body)
}

func (e *APIError) Unwrap() error {
	return e.Sentinel
}
