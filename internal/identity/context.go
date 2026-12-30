package identity

import "context"

type (
	ctxKey       struct{}
	cacheOnlyKey struct{}
)

// NewContext returns a context that carries the authenticated client.
func NewContext(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// FromContext returns the authenticated client. ok is false on public routes.
func FromContext(ctx context.Context) (c Client, ok bool) {
	c, ok = ctx.Value(ctxKey{}).(Client)
	return c, ok
}

// WithCacheOnly asks a checker to use only what it already has in memory. The
// gateway does this for an address with too many failed attempts, so that others
// who share the address keep working while the guesses cost no lookups.
func WithCacheOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, cacheOnlyKey{}, true)
}

// CacheOnly reports whether lookups are forbidden for this request.
func CacheOnly(ctx context.Context) bool {
	only, _ := ctx.Value(cacheOnlyKey{}).(bool)
	return only
}
