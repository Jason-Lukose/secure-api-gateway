package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/identity"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const maxIdempotencyKey = 255

type publishedView struct {
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	ClientID   string    `json:"client_id"`
	CreatedAt  time.Time `json:"created_at"`
	Deliveries int       `json:"deliveries"`
}

func (a *api) publish(w http.ResponseWriter, r *http.Request, c identity.Client) {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !validIdempotencyKey(keys[0]) {
		invalid(w, "Send one Idempotency-Key header of 1 to 255 printable ASCII characters without spaces.")
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	fields, ok := object(w, r, body, "client_id", "type", "data")
	if !ok {
		return
	}
	clientID, ok := text(fields["client_id"])
	if !ok || !config.ValidName(clientID) || len(clientID) > 255 {
		invalid(w, "client_id must be a client's ID.")
		return
	}
	eventType, ok := text(fields["type"])
	if !ok || !validEventType(eventType) {
		invalid(w, "type must be 1 to 128 characters: lower-case words joined by dots, such as order.shipped.")
		return
	}
	if fields["data"].Kind() != '{' {
		invalid(w, "data must be a JSON object.")
		return
	}
	// Only spaces are removed. Decoding and encoding again could change numbers.
	var data bytes.Buffer
	if err := json.Compact(&data, fields["data"]); err != nil {
		a.internal(w, r, c, err)
		return
	}

	id, now := webhook.NewID("evt"), time.Now().UTC().Truncate(time.Microsecond) // what Postgres keeps
	envelope, err := envelope(id, eventType, now, data.Bytes())
	if err != nil {
		a.internal(w, r, c, err)
		return
	}
	ctx, cancel := storeContext(r)
	defer cancel()
	stored, deliveries, _, err := a.store.Publish(ctx, webhook.Event{
		Tenant: c.Tenant, ID: id, ClientID: clientID, PublisherID: c.ID, Type: eventType, Body: envelope,
		IdempotencyKey: keys[0], RequestHash: requestHash([]byte(clientID), []byte(eventType), data.Bytes()), CreatedAt: now,
	})
	if err != nil {
		a.storeFailed(w, r, c, err)
		return
	}
	reply(w, http.StatusAccepted, publishedView{
		ID: stored.ID, Type: stored.Type, ClientID: stored.ClientID, CreatedAt: stored.CreatedAt.UTC(), Deliveries: deliveries,
	})
}

func validIdempotencyKey(s string) bool {
	return s != "" && len(s) <= maxIdempotencyKey && !strings.ContainsFunc(s, func(c rune) bool { return c < '!' || c > '~' })
}

// envelope is what partners receive. It is put together by hand, because
// json.Marshal would rewrite characters such as "<" inside data.
func envelope(id, eventType string, at time.Time, data []byte) ([]byte, error) {
	head, err := json.Marshal(struct {
		ID        string    `json:"id"`
		Type      string    `json:"type"`
		CreatedAt time.Time `json:"created_at"`
	}{id, eventType, at})
	if err != nil {
		return nil, err
	}
	out := append(head[:len(head)-1], `,"data":`...)
	return append(append(out, data...), '}'), nil
}

// requestHash writes each part's length first, so that moving bytes from one part
// to the next changes the hash.
func requestHash(parts ...[]byte) (sum [32]byte) {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(p))))
		_, _ = h.Write(p)
	}
	h.Sum(sum[:0])
	return sum
}
