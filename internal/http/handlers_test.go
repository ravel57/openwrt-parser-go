package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"openwrt-parser-go/internal/domain"
	imigrate "openwrt-parser-go/internal/migrate"
	"openwrt-parser-go/internal/service"
	"openwrt-parser-go/internal/storage"
)

func newTestTopologyHandler(t *testing.T) (*Handler, func()) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "http.sqlite")
	if err := imigrate.Up(dbPath); err != nil {
		t.Fatal(err)
	}
	repo, err := storage.New(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	topo := service.NewTopologyService(nil, repo, service.TopologyConfig{
		IgnoreVPNListName:      "ignoreVpn",
		IgnoreLanToVpnListName: "ignoreLanToVpn",
	})
	h := NewHandler(nil, nil, nil, nil, nil, topo, "", "ignoreVpn", "ignoreLanToVpn", time.Second, true)
	return h, repo.Close
}

func TestTopologyEndpointsMockMode(t *testing.T) {
	h, cleanup := newTestTopologyHandler(t)
	defer cleanup()

	router := h.Router()

	// 1. GET /api/v1/topology
	req := httptest.NewRequest(http.MethodGet, "/api/v1/topology?window=live", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /topology status=%d body=%s", rec.Code, rec.Body.String())
	}
	var snap domain.TopologyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.IsMock || snap.Router.Name != "OpenWrt-Router" || len(snap.Devices) == 0 {
		t.Fatalf("unexpected topology response: %+v", snap.Router)
	}

	// 2. PUT /api/v1/topology/node-meta
	body := `{"id":"dev:192.168.1.10","customName":"My Laptop","icon":"laptop","zone":"Office","posX":100,"posY":200,"pinned":true}`
	req = httptest.NewRequest(http.MethodPut, "/api/v1/topology/node-meta", bytes.NewBufferString(body))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /topology/node-meta status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. DELETE /api/v1/topology/layout
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/topology/layout", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /topology/layout status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. POST /api/v1/topology/device-control
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/device-control", bytes.NewBufferString(`{"ip":"192.168.1.15","paused":true,"speedLimitMbps":20}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /topology/device-control status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4b. POST /api/v1/topology/device-reset
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/device-reset", bytes.NewBufferString(`{"ip":"192.168.1.15"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /topology/device-reset status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. POST /api/v1/topology/ping
	req = httptest.NewRequest(http.MethodPost, "/api/v1/topology/ping", bytes.NewBufferString(`{"target":"1.1.1.1"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /topology/ping status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ping domain.PingResult
	if err := json.Unmarshal(rec.Body.Bytes(), &ping); err != nil {
		t.Fatal(err)
	}
	if ping.Status != "up" || ping.AvgMs == nil {
		t.Fatalf("unexpected ping result: %+v", ping)
	}

	// 6. GET /api/v1/topology/device-history
	req = httptest.NewRequest(http.MethodGet, "/api/v1/topology/device-history?ip=192.168.1.10", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /topology/device-history status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. GET /api/v1/topology/ws
	srv := httptest.NewServer(router)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/topology/ws?window=live"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer wsConn.Close()
	var wsSnap domain.TopologyResponse
	if err := wsConn.ReadJSON(&wsSnap); err != nil {
		t.Fatalf("ws read failed: %v", err)
	}
	if wsSnap.Router.ID != "router" || len(wsSnap.Devices) == 0 {
		t.Fatalf("unexpected ws snapshot: %+v", wsSnap.Router)
	}
}

func TestSingBoxBlockedEndpoints(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sb_http.sqlite")
	if err := imigrate.Up(dbPath); err != nil {
		t.Fatal(err)
	}
	repo, err := storage.New(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	sbSvc := service.NewSingBoxService(nil, repo)
	h := NewHandler(nil, nil, sbSvc, nil, nil, nil, "", "ignoreVpn", "ignoreLanToVpn", time.Second, false)
	router := h.Router()

	// POST add
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sing-box/blocked", bytes.NewBufferString(`{"destination":"ads.example.com, 1.2.3.4","comment":"Test"}`))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /sing-box/blocked status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET list
	req = httptest.NewRequest(http.MethodGet, "/api/v1/sing-box/blocked", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sing-box/blocked status=%d body=%s", rec.Code, rec.Body.String())
	}
	var items []domain.SingBoxBlockedDestination
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 blocked items, got %d: %+v", len(items), items)
	}

	// PUT toggle
	id := items[0].ID
	req = httptest.NewRequest(http.MethodPut, "/api/v1/sing-box/blocked/"+strconv.FormatInt(id, 10), bytes.NewBufferString(`{"enabled":false}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /sing-box/blocked status=%d body=%s", rec.Code, rec.Body.String())
	}

	// DELETE
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/sing-box/blocked/"+strconv.FormatInt(id, 10), nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /sing-box/blocked status=%d body=%s", rec.Code, rec.Body.String())
	}
}
