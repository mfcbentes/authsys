package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestLimiter(burst int, every time.Duration) (*Memory, *time.Time) {
	clock := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	m := NewMemory(burst, every)
	m.now = func() time.Time { return clock }
	return m, &clock
}

func TestMemory_RajadaERecarga(t *testing.T) {
	m, clock := newTestLimiter(3, 10*time.Second)

	for i := 1; i <= 3; i++ {
		if ok, _ := m.Allow("a"); !ok {
			t.Fatalf("tentativa %d deveria passar (rajada de 3)", i)
		}
	}

	ok, wait := m.Allow("a")
	if ok || wait <= 9*time.Second || wait > 10*time.Second {
		t.Fatalf("4ª tentativa deveria ser recusada com ~10s de espera; ok=%v wait=%v", ok, wait)
	}

	// A recusa NÃO gastou ficha: 10s depois há exatamente uma disponível.
	*clock = clock.Add(10 * time.Second)
	if ok, _ := m.Allow("a"); !ok {
		t.Fatal("após 10s deveria haver uma ficha")
	}
	if ok, _ := m.Allow("a"); ok {
		t.Fatal("e somente uma")
	}
}

func TestMemory_ChavesSaoIndependentes(t *testing.T) {
	m, _ := newTestLimiter(1, time.Minute)

	if ok, _ := m.Allow("a"); !ok {
		t.Fatal("a deveria passar")
	}
	if ok, _ := m.Allow("a"); ok {
		t.Fatal("a deveria estar esgotada")
	}
	if ok, _ := m.Allow("b"); !ok {
		t.Fatal("b não pode ser afetada pelo consumo de a")
	}
}

func TestMemory_SweepRemoveSomenteOciosos(t *testing.T) {
	m, clock := newTestLimiter(2, 30*time.Second) // idleTTL = 60s
	m.Allow("a")

	*clock = clock.Add(59 * time.Second)
	if n := m.Sweep(); n != 0 || m.Len() != 1 {
		t.Fatalf("ainda não é ocioso: removidos=%d len=%d", n, m.Len())
	}

	*clock = clock.Add(2 * time.Second)
	if n := m.Sweep(); n != 1 || m.Len() != 0 {
		t.Fatalf("deveria remover o ocioso: removidos=%d len=%d", n, m.Len())
	}
}

func TestMemory_Concorrencia(t *testing.T) {
	m, _ := newTestLimiter(10, time.Hour) // relógio fixo: nenhuma ficha é reposta

	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := m.Allow("mesma-chave"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	if allowed.Load() != 10 {
		t.Fatalf("exatamente 10 deveriam passar, passaram %d", allowed.Load())
	}
}
