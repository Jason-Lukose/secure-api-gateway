package identity

import "context"

type ctxKey struct{}

// NewContext returns a context that carries the authenticated client.
func NewContext(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// FromContext returns the authenticated client. ok is false on public routes.
func FromContext(ctx context.Context) (c Client, ok bool) {
	c, ok = ctx.Value(ctxKey{}).(Client)
	return c, ok
}
