package ecenter

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// findZone определяет имя зоны Edge-Center, соответствующее переданному FQDN.
//
// Алгоритм: перебирает суффиксы fqdn от длинного к короткому
// (foo.bar.example.com → bar.example.com → example.com)
// и для каждого делает GET /v2/zones/{guess}, ловя 404. Первое попадание — результат.
//
// Это надёжнее, чем GET /v2/zones?name=... с substring-фильтром:
//   - не зависит от лимита 100 у Ecenter
//   - не ломается на доменах вроде example.co.uk
//   - не зависит от внутренней логики поиска по подстроке
//
// Стоимость — N запросов (обычно 2-3), но findZone вызывается раз на CRUD-операцию.
//
// fqdn должен быть нормализован: без trailing dot, без префикса "*.".
func (p *Provider) findZone(ctx context.Context, fqdn string) (string, error) {
	fqdn = normalizeFQDN(fqdn)
	if fqdn == "" {
		return "", fmt.Errorf("ecenter: empty fqdn")
	}

	guesses := zoneGuesses(fqdn)
	if len(guesses) == 0 {
		return "", fmt.Errorf("ecenter: cannot derive zone from %q", fqdn)
	}

	for _, guess := range guesses {
		err := p.getZone(ctx, guess)
		if err == nil {
			return guess, nil
		}
		if errors.Is(err, ErrNotFound) {
			continue
		}
		// Любая другая ошибка (auth/network/5xx) — наружу как есть.
		return "", err
	}

	return "", fmt.Errorf("ecenter: no zone found for %q (tried %v)", fqdn, guesses)
}

// normalizeFQDN убирает trailing dot и префикс "*." (для wildcard-доменов).
func normalizeFQDN(fqdn string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	fqdn = strings.TrimPrefix(fqdn, "*.")
	return fqdn
}

// zoneGuesses строит список кандидатов на имя зоны от длинного к короткому,
// без последнего лейбла (TLD не может быть пользовательской зоной).
//
// foo.bar.example.com → ["foo.bar.example.com", "bar.example.com", "example.com"]
// example.com         → ["example.com"]
// com                 → []
func zoneGuesses(fqdn string) []string {
	parts := strings.Split(fqdn, ".")
	if len(parts) < 2 {
		return nil
	}
	guesses := make([]string, 0, len(parts)-1)
	for i := 0; i < len(parts)-1; i++ {
		guesses = append(guesses, strings.Join(parts[i:], "."))
	}
	return guesses
}
