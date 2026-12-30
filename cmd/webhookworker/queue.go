package main

import (
	"context"

	"github.com/Jason-Lukose/secure-api-gateway/internal/store"
)

// openQueue connects with the role gateway_worker.
func openQueue(ctx context.Context, url string) (queue, error) {
	s, err := store.OpenWorker(ctx, url)
	if err != nil {
		return nil, err // not s: a nil *WorkerStore would not be a nil queue
	}
	return s, nil
}
