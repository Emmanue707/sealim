package api_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Emmanue707/sealim/registry/internal/api"
	"github.com/Emmanue707/sealim/registry/internal/store"
	"github.com/Emmanue707/sealim/registry/internal/trust"
)

func TestDocumentListStatsVersion(t *testing.T) {
	clk := time.Unix(1735689600, 0).UTC()
	ts, issuerKey, _, _ := newTestServer(t, clk)
	pub := issuerKey.Public().(ed25519.PublicKey)
	kid := issuerKeyID(pub)

	register(t, ts, issuerKey, kid, docID, docHash, clk.Unix())
	other := "dddddddddddddddddddddddddddddddd"
	register(t, ts, issuerKey, kid, other, docHash, clk.Unix())

	vResp, err := http.Get(ts.URL + "/version")
	if err != nil {
		t.Fatal(err)
	}
	defer vResp.Body.Close()
	var ver map[string]string
	if err := json.NewDecoder(vResp.Body).Decode(&ver); err != nil {
		t.Fatal(err)
	}
	if ver["version"] != "dev" {
		t.Fatalf("version %#v", ver)
	}

	sResp, err := http.Get(ts.URL + "/v1/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	var stats map[string]float64
	if err := json.NewDecoder(sResp.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	if stats["valid"] != 2 || stats["total"] != 2 {
		t.Fatalf("stats %#v", stats)
	}

	listResp, err := http.Get(ts.URL + "/v1/documents?key_id=" + kid + "&status=valid&limit=1")
	if err != nil {
		t.Fatal(err)
	}
	defer listResp.Body.Close()
	var page struct {
		Items      []map[string]interface{} `json:"items"`
		NextCursor *string                  `json:"next_cursor"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("page %#v", page)
	}
	if _, ok := page.Items[0]["doc_hash"]; ok {
		t.Fatal("list leaked doc_hash")
	}

	nextURL := ts.URL + "/v1/documents?limit=1&cursor=" + *page.NextCursor
	nextResp, err := http.Get(nextURL)
	if err != nil {
		t.Fatal(err)
	}
	defer nextResp.Body.Close()
	var page2 struct {
		Items []map[string]interface{} `json:"items"`
	}
	if err := json.NewDecoder(nextResp.Body).Decode(&page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Items) != 1 {
		t.Fatalf("page2 %#v", page2)
	}
}

func TestRegisterExpiresAt(t *testing.T) {
	clk := time.Unix(1735689600, 0).UTC()
	ts, issuerKey, _, _ := newTestServer(t, clk)
	pub := issuerKey.Public().(ed25519.PublicKey)
	kid := issuerKeyID(pub)
	doc := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

	body, _ := json.Marshal(map[string]interface{}{
		"doc_id": doc, "doc_hash": docHash, "key_id": kid,
		"issued_at": clk.Unix(), "expires_at": clk.Unix() + 86400,
	})
	path := "/v1/documents"
	kidHdr, sig := signPOST(t, issuerKey, path, clk.Unix(), body)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Sealim-Key-Id", kidHdr)
	req.Header.Set("Sealim-Timestamp", strconv.FormatInt(clk.Unix(), 10))
	req.Header.Set("Sealim-Signature", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st["expires_at"] == nil {
		t.Fatalf("expires_at missing %#v", st)
	}
}

func TestWriteRateLimit(t *testing.T) {
	clk := time.Unix(1735689600, 0).UTC()
	ts, issuerKey, _, _ := newTestServerWithLimit(t, clk, 2)
	pub := issuerKey.Public().(ed25519.PublicKey)
	kid := issuerKeyID(pub)

	post := func(doc string) int {
		body, _ := json.Marshal(map[string]interface{}{
			"doc_id": doc, "doc_hash": docHash, "key_id": kid, "issued_at": clk.Unix(),
		})
		path := "/v1/documents"
		kidHdr, sig := signPOST(t, issuerKey, path, clk.Unix(), body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		req.Header.Set("Sealim-Key-Id", kidHdr)
		req.Header.Set("Sealim-Timestamp", strconv.FormatInt(clk.Unix(), 10))
		req.Header.Set("Sealim-Signature", sig)
		return doStatus(req)
	}

	if code := post("11111111111111111111111111111111"); code != http.StatusCreated {
		t.Fatalf("first %d", code)
	}
	if code := post("22222222222222222222222222222222"); code != http.StatusCreated {
		t.Fatalf("second %d", code)
	}
	if code := post("33333333333333333333333333333333"); code != http.StatusTooManyRequests {
		t.Fatalf("third want 429 got %d", code)
	}
}

func newTestServerWithLimit(t *testing.T, clk time.Time, perMinute int) (*httptest.Server, ed25519.PrivateKey, ed25519.PrivateKey, *trust.Store) {
	t.Helper()
	rSeed := testRegistrySeed()
	regKey := ed25519.NewKeyFromSeed(rSeed[:])
	regPub := regKey.Public().(ed25519.PublicKey)
	tr := testTrustJSON(t, regPub)
	iSeed := testIssuerSeed()
	issuerKey := ed25519.NewKeyFromSeed(iSeed[:])

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := api.New(st, tr, regKey, fixedClock{t: clk})
	srv.WriteLimiter = api.NewWriteLimiter(perMinute)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, issuerKey, regKey, tr
}
