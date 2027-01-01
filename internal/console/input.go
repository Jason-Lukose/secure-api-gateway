package console

import (
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/config"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	defaultPage = 50
	maxPage     = 100
	maxID       = 128
	maxCursor   = 300
)

// validID accepts the IDs people choose and the ones we make.
func validID(s string) bool { return len(s) <= maxID && config.ValidName(s) }

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return nil, invalid("Content-Type must be application/json.")
	}
	body, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return body, nil
	case errors.As(err, &tooLarge):
		w.Header().Set("Connection", "close")
		return nil, &problem{http.StatusRequestEntityTooLarge, apierr.CodeBodyTooLarge, "The request body is too large."}
	case errors.Is(err, os.ErrDeadlineExceeded):
		w.Header().Set("Connection", "close")
		return nil, &problem{http.StatusRequestTimeout, apierr.CodeBodyTimeout, "The request body arrived too slowly."}
	}
	return nil, invalid("The request body could not be read.")
}

// decode reads one JSON object into a struct. encoding/json/v2 refuses repeated
// names, invalid UTF-8, and anything after the object. Nulls are refused too,
// because they would silently mean "use the default".
func decode(body []byte, into any, nullable ...string) error {
	var fields map[string]jsontext.Value
	err := jsonv2.Unmarshal(body, &fields)
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return invalid("The body repeats a name in an object.")
	}
	if err != nil || fields == nil {
		return invalid("The body must be one JSON object.")
	}
	for name, v := range fields {
		if v.Kind() == 'n' && !slices.Contains(nullable, name) {
			return invalid(fmt.Sprintf("Field %.64q must not be null.", name))
		}
	}
	err = jsonv2.Unmarshal(body, into, jsonv2.RejectUnknownMembers(true))
	if err == nil {
		return nil
	}
	name := ""
	var where *jsonv2.SemanticError
	if errors.As(err, &where) {
		name = strings.TrimPrefix(string(where.JSONPointer), "/")
	}
	if errors.Is(err, jsonv2.ErrUnknownName) {
		return invalid(fmt.Sprintf("Unknown field %.64q.", name))
	}
	return invalid(fmt.Sprintf("Field %.64q has the wrong type or is out of range.", name))
}

// parseQuery refuses an unknown, repeated, or empty parameter: ignoring a misspelled
// filter would return everything. Only route may be empty, as documented.
func parseQuery(r *http.Request, names []string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalid("The query string is not valid.")
	}
	for name, values := range q {
		if !slices.Contains(names, name) || len(values) != 1 || (values[0] == "" && name != "route") {
			return nil, invalid(fmt.Sprintf("Query parameter %.64q is unknown, repeated, or empty.", name))
		}
	}
	return q, nil
}

func parseLimit(q url.Values) (int, error) {
	v := q.Get("limit")
	if v == "" {
		return defaultPage, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxPage {
		return 0, invalid("limit must be a whole number from 1 to 100.")
	}
	return n, nil
}

var errCursor = invalid("cursor is not valid. Use next_cursor from the previous page.")

// parsePage reads limit and cursor. The returned Limit is one more than asked for,
// which shows whether there is a next page.
func parsePage(q url.Values) (webhook.Page, error) {
	limit, err := parseLimit(q)
	if err != nil {
		return webhook.Page{}, err
	}
	p := webhook.Page{Limit: limit + 1}
	v := q.Get("cursor")
	if v == "" {
		return p, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil || len(v) > maxCursor {
		return p, errCursor
	}
	at, id, _ := strings.Cut(string(raw), ".")
	nanos, err := strconv.ParseInt(at, 10, 64)
	if err != nil || !validID(id) {
		return p, errCursor
	}
	p.After = webhook.Position{CreatedAt: time.Unix(0, nanos).UTC(), ID: id}
	return p, nil
}

func makeCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at.UnixNano(), 10) + "." + id))
}

// parseRange returns the last hour, day, or week, up to the end of the current step.
func parseRange(q url.Values, now time.Time) (Range, error) {
	var span, step time.Duration
	switch q.Get("range") {
	case "", "1h":
		span, step = time.Hour, time.Minute
	case "24h":
		span, step = 24*time.Hour, 15*time.Minute
	case "7d":
		span, step = 7*24*time.Hour, 2*time.Hour
	default:
		return Range{}, invalid("range must be 1h, 24h, or 7d.")
	}
	to := now.UTC().Truncate(step).Add(step)
	return Range{From: to.Add(-span), To: to, Step: step}, nil
}
