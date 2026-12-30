package platform

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Jason-Lukose/secure-api-gateway/internal/apierr"
	"github.com/Jason-Lukose/secure-api-gateway/internal/webhook"
)

type node = map[string]any

var document = sync.OnceValues(func() (node, error) {
	raw, err := os.ReadFile("../../docs/api/openapi.yaml")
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

// documentedErrors reads the status and code table of the Error response.
func documentedErrors(t *testing.T) map[int][]string {
	t.Helper()
	text, _ := at(loadDocument(t), "components", "responses", "Error", "description").(string)
	out := map[int][]string{}
	for line := range strings.Lines(text) {
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			continue
		}
		status, err := strconv.Atoi(strings.TrimSpace(cells[1]))
		if err != nil {
			continue
		}
		for i, part := range strings.Split(cells[2], "`") {
			if i%2 == 1 && part != "Retry-After" {
				out[status] = append(out[status], part)
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no error table in the document")
	}
	return out
}

// checkDocumented fails if an error response is not in the document's table.
// Every test request goes through it.
func checkDocumented(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var body struct {
		Error     struct{ Code, Message string }
		RequestID *string `json:"request_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Error.Message == "" || body.RequestID == nil {
		t.Errorf("not the standard error shape: %d %s", w.Code, w.Body)
		return
	}
	if !slices.Contains(documentedErrors(t)[w.Code], body.Error.Code) {
		t.Errorf("%d %s is not documented", w.Code, body.Error.Code)
	}
}

// The codes the gateway itself can send before or instead of the handler.
func TestContract_GatewayErrorsAreDocumented(t *testing.T) {
	table := documentedErrors(t)
	for status, codes := range map[int][]string{
		400: {apierr.CodeBadPath, apierr.CodeManyCredential},
		401: {apierr.CodeNoCredential, apierr.CodeBadCredential},
		403: {apierr.CodeScope, apierr.CodeKeyRequired},
		404: {apierr.CodeNoRoute},
		408: {apierr.CodeBodyTimeout},
		413: {apierr.CodeBodyTooLarge},
		429: {apierr.CodeRateLimited},
		503: {apierr.CodeUnavailable},
	} {
		for _, code := range codes {
			if !slices.Contains(table[status], code) {
				t.Errorf("%d %s is not documented", status, code)
			}
		}
	}
}

var methods = []string{"get", "put", "post", "delete", "patch"}

// TestContract_ResponsesHaveTheDocumentedFields shows that each one is routed.
func TestContract_PathsAndMethodsMatch(t *testing.T) {
	documented := map[string]bool{}
	for path, item := range at(loadDocument(t), "paths").(node) {
		for method := range item.(node) {
			if slices.Contains(methods, method) {
				documented[strings.ToUpper(method)+" "+path] = true
			}
		}
	}
	served := map[string]bool{}
	for _, e := range (&api{}).endpoints() {
		served[e.method+" "+e.path] = true
	}
	for k := range documented {
		if !served[k] {
			t.Errorf("documented but not served: %s", k)
		}
	}
	for k := range served {
		if !documented[k] {
			t.Errorf("served but not documented: %s", k)
		}
	}
}

// schema resolves $ref and merges allOf into one set of required names and
// properties.
func schema(t *testing.T, s any) (required []string, properties node, items any) {
	t.Helper()
	m := s.(node)
	if ref, ok := m["$ref"].(string); ok {
		return schema(t, at(loadDocument(t), strings.Split(strings.TrimPrefix(ref, "#/"), "/")...))
	}
	properties = node{}
	if all, ok := m["allOf"].([]any); ok {
		for _, part := range all {
			r, p, _ := schema(t, part)
			required = append(required, r...)
			for k, v := range p {
				properties[k] = v
			}
		}
		return required, properties, nil
	}
	list, _ := m["required"].([]any)
	for _, v := range list {
		required = append(required, v.(string))
	}
	if p, ok := m["properties"].(node); ok {
		properties = p
	}
	return required, properties, m["items"]
}

// conform checks that value has exactly the required fields, at every level.
func conform(t *testing.T, where string, s, value any) {
	t.Helper()
	required, properties, items := schema(t, s)
	switch v := value.(type) {
	case node:
		var got []string
		for k, inner := range v {
			got = append(got, k)
			if p, ok := properties[k]; ok {
				conform(t, where+"."+k, p, inner)
			}
		}
		slices.Sort(got)
		slices.Sort(required)
		if !slices.Equal(got, required) {
			t.Errorf("%s has %v, the document requires %v", where, got, required)
		}
	case []any:
		if len(v) == 0 {
			t.Errorf("%s is empty, so its items were not checked", where)
		}
		for i, inner := range v {
			conform(t, fmt.Sprintf("%s[%d]", where, i), items, inner)
		}
	}
}

func TestContract_ResponsesHaveTheDocumentedFields(t *testing.T) {
	f := newFixture(t)
	f.store.fanout = 1
	id, _ := f.create(alice)
	f.seedDelivery(alice, "dlv_1", time.Now())
	f.store.attempts["dlv_1"] = []webhook.Attempt{{Number: 1, Finished: true, StatusCode: 200}, {Number: 2}}
	checked := map[string]bool{}
	check := func(method, template, path, body string) {
		t.Helper()
		res := f.do(alice, method, path, body, "Idempotency-Key", "k")
		responses := at(loadDocument(t), "paths", template, strings.ToLower(method), "responses").(node)
		response, ok := responses[strconv.Itoa(res.Code)]
		if !ok {
			t.Fatalf("%s %s: status %d is not documented: %s", method, template, res.Code, res.Body)
		}
		checked[method+" "+template] = true
		s := at(response, "content", "application/json", "schema")
		if s == nil {
			if res.Body.Len() != 0 {
				t.Errorf("%s %s: unexpected body %s", method, template, res.Body)
			}
			return
		}
		if got := res.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("%s %s: Content-Type %q", method, template, got)
		}
		conform(t, method+" "+template, s, res.object())
	}
	one, rotate := "/webhook-endpoints/{endpoint_id}", "/webhook-endpoints/"+id+"/rotate-secret"
	check("POST", "/events", "/events", publishBody)
	check("POST", "/webhook-endpoints", "/webhook-endpoints", createBody)
	check("POST", one+"/rotate-secret", rotate, "")
	check("GET", "/webhook-endpoints", "/webhook-endpoints", "")
	check("GET", one, "/webhook-endpoints/"+id, "")
	check("POST", one+"/disable", "/webhook-endpoints/"+id+"/disable", "")
	check("POST", one+"/enable", "/webhook-endpoints/"+id+"/enable", "")
	check("GET", "/deliveries", "/deliveries", "")
	check("GET", "/deliveries/{delivery_id}", "/deliveries/dlv_1", "")
	check("POST", "/deliveries/{delivery_id}/replay", "/deliveries/dlv_1/replay", "")
	check("DELETE", one, "/webhook-endpoints/"+id, "")
	if len(checked) != len((&api{}).endpoints()) {
		t.Errorf("checked %d operations", len(checked))
	}
}
