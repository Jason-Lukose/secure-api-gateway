package platform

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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

const (
	defaultPage = 20
	maxPage     = 100
	maxCursor   = 200
)

var (
	// idPattern is looser than our IDs. It keeps odd bytes out of queries and logs.
	idPattern        = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	eventTypePattern = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*$`)
)

func validEventType(s string) bool { return len(s) <= 128 && eventTypePattern.MatchString(s) }

// readBody reads the body, which the gateway has capped.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return body, true
	case errors.As(err, &tooLarge):
		w.Header().Set("Connection", "close")
		fail(w, http.StatusRequestEntityTooLarge, apierr.CodeBodyTooLarge, "The request body is too large.")
	case errors.Is(err, os.ErrDeadlineExceeded):
		w.Header().Set("Connection", "close")
		fail(w, http.StatusRequestTimeout, apierr.CodeBodyTimeout, "The request body arrived too slowly.")
	default:
		invalid(w, "The request body could not be read.")
	}
	return nil, false
}

// object parses body as one JSON object with no names but these. encoding/json/v2
// refuses repeated names at any depth, invalid UTF-8, and anything after the
// value, so we and the receiver cannot read the same bytes differently.
func object(w http.ResponseWriter, r *http.Request, body []byte, names ...string) (map[string]jsontext.Value, bool) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		invalid(w, "Content-Type must be application/json.")
		return nil, false
	}
	var fields map[string]jsontext.Value
	err = jsonv2.Unmarshal(body, &fields)
	switch {
	case errors.Is(err, jsontext.ErrDuplicateName):
		invalid(w, "The body repeats a name in an object.")
	case err != nil || fields == nil:
		invalid(w, "The body must be one JSON object.")
	default:
		for name := range fields {
			if !slices.Contains(names, name) {
				invalid(w, fmt.Sprintf("Unknown field %.64q.", name))
				return nil, false
			}
		}
		return fields, true
	}
	return nil, false
}

// text returns a field that must be a string.
func text(v jsontext.Value) (s string, ok bool) {
	return s, v.Kind() == '"' && jsonv2.Unmarshal(v, &s) == nil
}

// query returns the parameters of a list request. An unknown, repeated, or empty
// one is refused: ignoring a misspelled filter would return everything.
func query(w http.ResponseWriter, r *http.Request, names ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		invalid(w, "The query string is not valid.")
		return nil, false
	}
	for name, values := range q {
		if !slices.Contains(names, name) || len(values) != 1 || values[0] == "" {
			invalid(w, fmt.Sprintf("Query parameter %.64q is unknown, repeated, or empty.", name))
			return nil, false
		}
	}
	return q, true
}

// page reads limit and cursor. The returned Limit is one more than asked for,
// which shows whether there is a next page.
func page(w http.ResponseWriter, q url.Values) (webhook.Page, bool) {
	p := webhook.Page{Limit: defaultPage}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxPage {
			invalid(w, "limit must be a whole number from 1 to 100.")
			return p, false
		}
		p.Limit = n
	}
	p.Limit++
	if v := q.Get("cursor"); v != "" {
		pos, ok := parseCursor(v)
		if !ok {
			invalid(w, "cursor is not valid. Use next_cursor from the previous page.")
			return p, false
		}
		p.After = pos
	}
	return p, true
}

func makeCursor(p webhook.Position) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(p.CreatedAt.UnixNano(), 10) + "." + p.ID))
}

func parseCursor(s string) (webhook.Position, bool) {
	if len(s) > maxCursor {
		return webhook.Position{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return webhook.Position{}, false
	}
	at, id, _ := strings.Cut(string(raw), ".")
	nanos, err := strconv.ParseInt(at, 10, 64)
	if err != nil || !idPattern.MatchString(id) {
		return webhook.Position{}, false
	}
	return webhook.Position{CreatedAt: time.Unix(0, nanos).UTC(), ID: id}, true
}

// pathID returns an ID from the path. One we could not have made does not exist.
func pathID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	id := r.PathValue(name)
	if !idPattern.MatchString(id) {
		notFound(w)
		return "", false
	}
	return id, true
}
