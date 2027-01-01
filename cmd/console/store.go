package main

import (
	"context"

	postgres "github.com/Jason-Lukose/secure-api-gateway/internal/store"
)

func openStore(ctx context.Context, url string) (store, error) {
	st, err := postgres.OpenConsole(ctx, url)
	if err != nil {
		return nil, err // not a nil *ConsoleStore inside the interface
	}
	return st, nil
}
