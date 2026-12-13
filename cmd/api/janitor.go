package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/mfcbentes/authsys/internal/application/auth"
)

// runSessionJanitor remove refresh tokens vencidos: uma vez na subida e depois a cada `every`.
// Retorna quando ctx é cancelado.
func runSessionJanitor(ctx context.Context, log *slog.Logger, svc *auth.SessionService, every time.Duration) {
	purge := func() {
		n, err := svc.PurgeExpired(ctx)
		switch {
		case err != nil && ctx.Err() == nil: // erro durante o desligamento é esperado
			log.Error("falha ao remover refresh tokens expirados", slog.Any("error", err))
		case n > 0:
			log.Info("refresh tokens expirados removidos", slog.Int64("count", n))
		}
	}

	purge()

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			purge()
		}
	}
}
