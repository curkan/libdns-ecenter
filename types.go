package ecenter

// resourceRecord — одно значение внутри RRSet в формате Edge-Center DNS API.
// Поле content всегда массив строк; для большинства типов записей — длиной 1.
type resourceRecord struct {
	Content []string `json:"content"`
	Enabled bool     `json:"enabled"`
}

// rrSet — набор значений с общим именем/типом/TTL.
// Это та сущность, которой оперирует Edge-Center API: один POST/PUT/DELETE на весь набор.
type rrSet struct {
	Name            string           `json:"name,omitempty"`
	Type            string           `json:"type,omitempty"`
	TTL             int              `json:"ttl"`
	ResourceRecords []resourceRecord `json:"resource_records"`
}

// rrSetsResponse — ответ GET /v2/zones/{zone}/rrsets?all=true.
type rrSetsResponse struct {
	RRSets []rrSet `json:"rrsets"`
}

// zone — метаинформация о зоне (нам нужно только имя).
type zone struct {
	Name string `json:"name"`
}
