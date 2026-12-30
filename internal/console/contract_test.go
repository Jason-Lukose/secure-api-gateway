package console

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"
)

type node = map[string]any

var document = sync.OnceValues(func() (node, error) {
	raw, err := os.ReadFile("../../docs/api/admin.yaml")
	if err != nil {
		return nil, err
	}
	var doc node
	return doc, yaml.Unmarshal(raw, &doc)
})

func loadDocument(t *testing.T) node {
	t.Helper()
	doc, err := document()
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// at walks the document by key.
func at(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(node)
		v = m[k]
	}
	return v
}

// documentedOperations returns "GET /me" and so on.
func documentedOperations(t *testing.T) []string {
	t.Helper()
	var out []string
	for path, item := range at(loadDocument(t), "paths").(node) {
		for method := range item.(node) {
			if method != "parameters" {
				out = append(out, strings.ToUpper(method)+" "+path)
			}
		}
	}
	slices.Sort(out)
	return out
}

var statusOrCode = regexp.MustCompile("\\b([1-5][0-9]{2})\\b|`([a-z_]+)`")

// checkDocumented fails if an error is not in the document's list. Every error of
// every test request goes through it.
func checkDocumented(t *testing.T, res response) {
	t.Helper()
	if res.code() == "" || res.object()["request_id"] == "" || res.object()["request_id"] == nil {
		t.Errorf("not the standard error shape: %d %s", res.StatusCode, res.body)
	}
	if res.StatusCode == http.StatusMethodNotAllowed {
		return // for a method that the document does not have
	}
	text, _ := at(loadDocument(t), "components", "responses", "Error", "description").(string)
	status := 0
	for _, m := range statusOrCode.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			status, _ = strconv.Atoi(m[1])
		} else if status == res.StatusCode && m[2] == res.code() {
			return
		}
	}
	t.Errorf("%d %s is not documented", res.StatusCode, res.code())
}

func TestS27_OperationsMatchTheDocument(t *testing.T) {
	var served []string
	for _, op := range (&app{}).operations() {
		served = append(served, op.method+" "+op.path)
	}
	slices.Sort(served)
	if want := documentedOperations(t); !slices.Equal(served, want) {
		t.Errorf("served:     %v\ndocumented: %v", served, want)
	}
}

// resolve follows $ref and merges allOf.
func resolve(t *testing.T, s any) node {
	t.Helper()
	m := s.(node)
	if ref, ok := m["$ref"].(string); ok {
		return resolve(t, at(loadDocument(t), strings.Split(strings.TrimPrefix(ref, "#/"), "/")...))
	}
	all, ok := m["allOf"].([]any)
	if !ok {
		return m
	}
	merged := node{}
	for _, part := range all {
		for k, v := range at(resolve(t, part), "properties").(node) {
			merged[k] = v
		}
	}
	return node{"type": "object", "properties": merged}
}

// conform checks types, enums, and that every documented field is there and no other.
func conform(t *testing.T, where string, s, value any) {
	t.Helper()
	m := resolve(t, s)
	if enum, ok := m["enum"].([]any); ok && !slices.Contains(enum, value) {
		t.Errorf("%s is %v, want one of %v", where, value, enum)
	}
	if m["type"] != nil && !hasType(m["type"], value) {
		t.Errorf("%s is %v, want type %v", where, value, m["type"])
	}
	switch v := value.(type) {
	case node:
		properties, ok := m["properties"].(node)
		if !ok {
			return // free form
		}
		for k := range properties {
			if _, ok := v[k]; !ok {
				t.Errorf("%s.%s is missing", where, k)
			}
		}
		for k, inner := range v {
			if properties[k] == nil {
				t.Errorf("%s.%s is not documented", where, k)
				continue
			}
			conform(t, where+"."+k, properties[k], inner)
		}
	case []any:
		if len(v) == 0 {
			t.Errorf("%s is empty, so its items were not checked", where)
		}
		for i, inner := range v {
			conform(t, fmt.Sprintf("%s[%d]", where, i), m["items"], inner)
		}
	}
}

func hasType(want, v any) bool {
	if list, ok := want.([]any); ok {
		return slices.ContainsFunc(list, func(w any) bool { return hasType(w, v) })
	}
	switch v := v.(type) {
	case nil:
		return want == "null"
	case string:
		return want == "string"
	case bool:
		return want == "boolean"
	case float64:
		return want == "number" || (want == "integer" && v == math.Trunc(v))
	case []any:
		return want == "array"
	}
	return want == "object"
}

func TestS27_ResponsesMatchTheDocument(t *testing.T) {
	f := newFixture(t)
	r, err := parseRoute("acme", []byte(routeBody))
	if err != nil {
		t.Fatal(err)
	}
	f.store.routes = append(f.store.routes, r)
	bodies := map[string]string{
		"POST /routes": routeBody, "PUT /routes/{id}": routeBody, "POST /clients": `{"id":"shop"}`,
		"POST /keys": `{"client_id":"shop","scopes":["orders:read"],"expires_at":null}`,
	}
	for _, name := range documentedOperations(t) {
		method, path, _ := strings.Cut(name, " ")
		target := strings.ReplaceAll(path, "{id}", "orders")
		if strings.HasPrefix(name, "GET /webhook-endpoints") || name == "GET /deliveries" || name == "GET /audit" {
			target += "?limit=1" // so that next_cursor is set
		}
		res := f.api(acmeAdmin, method, target, bodies[name])
		responses := at(loadDocument(t), "paths", path, strings.ToLower(method), "responses").(node)
		documented, ok := responses[strconv.Itoa(res.StatusCode)]
		if !ok || res.StatusCode >= 300 {
			t.Errorf("%s: %d is not a documented success: %s", name, res.StatusCode, res.body)
			continue
		}
		if got := res.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control %q", name, got)
		}
		s := at(documented, "content", "application/json", "schema")
		if s == nil {
			if res.body != "" {
				t.Errorf("%s: unexpected body %s", name, res.body)
			}
			continue
		}
		if got := res.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("%s: Content-Type %q", name, got)
		}
		conform(t, name, s, any(res.object()))
	}
}
