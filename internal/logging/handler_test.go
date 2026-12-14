package logging_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/mfcbentes/authsys/internal/logging"
)

func TestHandler_AnexaRequestID(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(logging.NewHandler(slog.NewTextHandler(&buf, nil)))
	ctx := logging.WithRequestID(context.Background(), "abc123")

	log.InfoContext(ctx, "simples")
	log.With("layer", "service").InfoContext(ctx, "com atributos") // o caso traiçoeiro
	log.WithGroup("g").InfoContext(ctx, "com grupo")
	log.InfoContext(context.Background(), "sem id")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("esperava 4 linhas, obtive %d:\n%s", len(lines), buf.String())
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(lines[i], "request_id=abc123") {
			t.Errorf("linha %d deveria ter request_id: %s", i+1, lines[i])
		}
	}
	if strings.Contains(lines[3], "request_id") {
		t.Errorf("sem ID no contexto, não deve haver request_id: %s", lines[3])
	}
}
