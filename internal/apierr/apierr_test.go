package apierr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestS29_ErrorBodyCarriesRequestID(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set(RequestIDHeader, "abc")
	Write(rec, http.StatusNotFound, CodeNoRoute, "no route")

	var got body
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusNotFound || got.RequestID != "abc" || got.Error.Code != CodeNoRoute {
		t.Fatalf("status=%d body=%+v", rec.Code, got)
	}
}
