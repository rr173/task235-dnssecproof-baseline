package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestRealMuxHealthAndCaptureEndpoints(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "http.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	srv := httptest.NewServer(New(service.New(st), "test").Handler)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/health")
	if err != nil {
		t.Fatalf("health request: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("health status=%d body=%s", resp.StatusCode, body)
	}
	resp.Body.Close()

	body, _ := json.Marshal(map[string]any{
		"label": "http", "source": "test", "query_line": "nx.example.com. IN A",
		"records": []string{"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5"},
	})
	resp, err = http.Post(srv.URL+"/api/captures", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("capture request: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("capture status=%d body=%s", resp.StatusCode, data)
	}
	var got struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		resp.Body.Close()
		t.Fatalf("decode capture: %v", err)
	}
	resp.Body.Close()
	if got.ID == 0 {
		t.Fatal("capture endpoint returned no id")
	}
	resp, err = http.Get(srv.URL + "/api/captures/" + formatID(got.ID))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("get capture status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
}

func formatID(id int64) string {
	return strconv.FormatInt(id, 10)
}
