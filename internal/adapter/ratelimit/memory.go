package ratelimit

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type entry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// Memory limita tentativas por chave, em memória (válido para UMA instância do servidor).
type Memory struct {
	mu      sync.Mutex
	entries map[string]*entry
	limit   rate.Limit
	burst   int
	idleTTL time.Duration
	now     func() time.Time
}

// NewMemory cria baldes com `burst` fichas, repostas a cada `refillEvery`.
func NewMemory(burst int, refillEvery time.Duration) *Memory {
	if burst < 1 || refillEvery <= 0 {
		panic("ratelimit: burst e refillEvery devem ser positivos") // erro de programação, não de runtime
	}
	return &Memory{
		entries: make(map[string]*entry),
		limit:   rate.Every(refillEvery),
		burst:   burst,
		// Um balde ocioso por burst*refillEvery já está cheio de novo: apagá-lo é INDISTINGUÍVEL
		// de ele nunca ter existido. A limpeza não abre brecha para o atacante.
		idleTTL: time.Duration(burst) * refillEvery,
		now:     time.Now,
	}
}

// Allow consome uma ficha da chave. Se não houver, devolve false e quanto esperar.
func (m *Memory) Allow(key string) (bool, time.Duration) {
	now := m.now()

	m.mu.Lock()
	e, ok := m.entries[key]
	if !ok {
		e = &entry{limiter: rate.NewLimiter(m.limit, m.burst)}
		m.entries[key] = e
	}
	e.lastSeen = now
	m.mu.Unlock()

	res := e.limiter.ReserveN(now, 1)
	if delay := res.DelayFrom(now); delay > 0 {
		res.CancelAt(now) // tentativa recusada não deve gastar ficha (nem alongar a espera)
		return false, delay
	}
	return true, 0
}

// Sweep remove baldes ociosos e devolve quantos removeu.
func (m *Memory) Sweep() int {
	cutoff := m.now().Add(-m.idleTTL)

	m.mu.Lock()
	defer m.mu.Unlock()

	removed := 0
	for key, e := range m.entries {
		if e.lastSeen.Before(cutoff) {
			delete(m.entries, key)
			removed++
		}
	}
	return removed
}

func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// Run executa a limpeza periódica até ctx ser cancelado. Use: go limiter.Run(ctx).
func (m *Memory) Run(ctx context.Context) {
	every := m.idleTTL / 2
	if every < time.Second {
		every = time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Sweep()
		}
	}
}
