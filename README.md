# libdns-ecenter

Реализация интерфейса [libdns](https://github.com/libdns/libdns) для Edge-Center DNS API.

Используется в Caddy через обёртку [`caddy-dns-ecenter`](https://github.com/curkan/caddy-dns-ecenter), но может применяться и самостоятельно — например, в скриптах автоматизации DNS на Go.

## Установка

```bash
go get github.com/curkan/libdns-ecenter
```

## Пример использования

```go
package main

import (
    "context"
    "fmt"

    "github.com/curkan/libdns-ecenter"
    "github.com/libdns/libdns"
)

func main() {
    p := &ecenter.Provider{
        APIToken: "your-api-token-here",
    }

    records, err := p.GetRecords(context.Background(), "example.com.")
    if err != nil {
        panic(err)
    }
    for _, r := range records {
        fmt.Printf("%s %s %s\n", r.Name, r.Type, r.Value)
    }

    _, err = p.AppendRecords(context.Background(), "example.com.", []libdns.Record{
        {Type: "TXT", Name: "_acme-challenge", Value: "validation-token"},
    })
    if err != nil {
        panic(err)
    }
}
```

## Конфигурация

| Поле | По умолчанию | Описание |
|------|--------------|----------|
| `APIToken` | (обязательно) | API-токен Edge-Center |
| `APIURL` | `https://api.edgecenter.ru/dns` | Базовый URL DNS API (для on-premise/прокси) |

## Реализованные интерфейсы libdns

- `RecordGetter`
- `RecordAppender` — с merge при конфликте, чтобы wildcard + apex ACME-челленджи не перезаписывали друг друга
- `RecordSetter`
- `RecordDeleter` — идемпотентен, отсутствие записи не приводит к ошибке

## Лицензия

Apache License 2.0. См. [LICENSE](LICENSE).
