package evidence

import (
	"encoding/json"
	"fmt"
	"sync"
)

type Status string

const (
	StatusOk      Status = "ok"
	StatusEmpty   Status = "empty"
	StatusError   Status = "error"
	StatusDenied  Status = "denied"
	StatusTimeout Status = "timeout"
)

type Item struct {
	ID          string           `json:"id"` // E1, E2, ...
	Query       string           `json:"query"`
	TimeRange   string           `json:"time_range"`
	Status      Status           `json:"status"`
	RowCount    int              `json:"row_count"`
	SummaryJSON string           `json:"summary_json"`
	RawRows     []map[string]any `json:"-"`
}

type Store struct {
	items    map[string]*Item
	order    []string
	ticketID int
	mu       sync.RWMutex
}

func NewStore(ticketID int) *Store {
	return &Store{
		items:    make(map[string]*Item),
		ticketID: ticketID,
	}
}

func (s *Store) TicketID() int {
	return s.ticketID
}

func (s *Store) Add(query, timeRange string, status Status, rawRows []map[string]any) *Item {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := len(s.order) + 1
	id := fmt.Sprintf("E%d", n)
	for {
		if _, exists := s.items[id]; !exists {
			break
		}
		n++
		id = fmt.Sprintf("E%d", n)
	}
	summaryBytes, _ := json.Marshal(rawRows)
	if len(rawRows) > 5 {
		summaryBytes, _ = json.Marshal(rawRows[:5])
	}

	item := &Item{
		ID:          id,
		Query:       query,
		TimeRange:   timeRange,
		Status:      status,
		RowCount:    len(rawRows),
		SummaryJSON: string(summaryBytes),
		RawRows:     rawRows,
	}
	s.items[id] = item
	s.order = append(s.order, id)
	return item
}

// AddExisting restores a previously persisted evidence record into the store while preserving its ID.
func (s *Store) AddExisting(id, query, timeRange string, status Status, rowCount int, summaryJSON string, rawRows []map[string]any) *Item {
	if id == "" {
		return s.Add(query, timeRange, status, rawRows)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if rowCount == 0 && len(rawRows) > 0 {
		rowCount = len(rawRows)
	}
	item := &Item{
		ID:          id,
		Query:       query,
		TimeRange:   timeRange,
		Status:      status,
		RowCount:    rowCount,
		SummaryJSON: summaryJSON,
		RawRows:     rawRows,
	}
	if _, exists := s.items[id]; !exists {
		s.order = append(s.order, id)
	}
	s.items[id] = item
	return item
}

func (s *Store) Get(id string) (*Item, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.items[id]
	return item, ok
}

func (s *Store) List() []*Item {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []*Item
	for _, id := range s.order {
		list = append(list, s.items[id])
	}
	return list
}
