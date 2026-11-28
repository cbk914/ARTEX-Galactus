package sandboxbroker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func brokerRequest(t *testing.T, handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestBrokerStatusIsBodylessAndDoesNotCreateSandbox(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	response := brokerRequest(t, handler, http.MethodGet, "/v1/status", "")
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || engine.created != 0 {
		t.Fatalf("status response=%d body=%q created=%d", response.Code, response.Body.String(), engine.created)
	}
}

func TestBrokerStatusFailsClosedAfterAmbiguousCreation(t *testing.T) {
	engine := &fakeEngine{failure: "volume-create"}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	if got := brokerRequest(t, handler, http.MethodGet, "/v1/status", ""); got.Code != http.StatusNoContent {
		t.Fatalf("initial status = %d", got.Code)
	}
	if got := brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes", `{"campaign_id":42}`); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("ambiguous create status = %d", got.Code)
	}
	got := brokerRequest(t, handler, http.MethodGet, "/v1/status", "")
	if got.Code != http.StatusServiceUnavailable || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unsafe broker status = %d cache-control = %q", got.Code, got.Header().Get("Cache-Control"))
	}
	if strings.Contains(got.Body.String(), "volume") || strings.Contains(got.Body.String(), broker.owner) {
		t.Fatalf("status exposed broker internals: %q", got.Body.String())
	}
}

func TestBrokerStatusFailsClosedWhenDockerImageUnavailable(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	if got := brokerRequest(t, handler, http.MethodGet, "/v1/status", ""); got.Code != http.StatusNoContent {
		t.Fatalf("initial status = %d", got.Code)
	}
	engine.failure = "image"
	got := brokerRequest(t, handler, http.MethodGet, "/v1/status", "")
	if got.Code != http.StatusServiceUnavailable || strings.Contains(got.Body.String(), "image failure") {
		t.Fatalf("unavailable image status = %d body = %q", got.Code, got.Body.String())
	}
	engine.failure = ""
	if got := brokerRequest(t, handler, http.MethodGet, "/v1/status", ""); got.Code != http.StatusNoContent {
		t.Fatalf("recovered status = %d", got.Code)
	}
}

func TestBrokerHTTPUsesOpaqueHandleWithoutCampaignSelectorOnRun(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	created := brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes", `{"campaign_id":42}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", created.Code, created.Body.String())
	}
	var result struct{ Handle string }
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || len(result.Handle) != 64 {
		t.Fatalf("opaque handle: %+v %v", result, err)
	}
	path := "/v1/sandboxes/" + result.Handle + "/run"
	bad := brokerRequest(t, handler, http.MethodPost, path, `{"command":"echo synthetic","campaign_id":99}`)
	if bad.Code != http.StatusBadRequest || engine.executed != 0 {
		t.Fatalf("accepted caller campaign selector: %d", bad.Code)
	}
	run := brokerRequest(t, handler, http.MethodPost, path, `{"command":"echo synthetic"}`)
	if run.Code != http.StatusOK || !bytes.Contains(run.Body.Bytes(), []byte("ran: echo synthetic")) {
		t.Fatalf("run: %d %s", run.Code, run.Body.String())
	}
	removed := brokerRequest(t, handler, http.MethodDelete, "/v1/sandboxes/"+result.Handle, "")
	if removed.Code != http.StatusNoContent || engine.removed != 1 {
		t.Fatalf("remove: %d removed=%d", removed.Code, engine.removed)
	}
	if got := brokerRequest(t, handler, http.MethodPost, path, `{"command":"echo again"}`); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("retired handle accepted: %d", got.Code)
	}
}

func TestBrokerHTTPBoundCreateReusesOnlyMatchingBinding(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	binding := strings.Repeat("a", 64)
	lookup := func(token string) *httptest.ResponseRecorder {
		return brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes/lookup", fmt.Sprintf(`{"campaign_id":42,"binding":%q}`, token))
	}
	if got := lookup(binding); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"found":false`) || engine.created != 0 {
		t.Fatalf("empty lookup created sandbox: status=%d body=%q", got.Code, got.Body.String())
	}
	create := func(token string) *httptest.ResponseRecorder {
		return brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes", fmt.Sprintf(`{"campaign_id":42,"binding":%q}`, token))
	}
	first := create(binding)
	second := create(binding)
	var firstResult, secondResult struct {
		Handle  string `json:"handle"`
		Created bool   `json:"created"`
	}
	if json.Unmarshal(first.Body.Bytes(), &firstResult) != nil || json.Unmarshal(second.Body.Bytes(), &secondResult) != nil {
		t.Fatal("bound create returned invalid JSON")
	}
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated || firstResult.Handle == "" || firstResult.Handle != secondResult.Handle || !firstResult.Created || secondResult.Created || engine.created != 1 {
		t.Fatalf("bound create: first=%d second=%d created=%d", first.Code, second.Code, engine.created)
	}
	if got := lookup(binding); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), firstResult.Handle) || !strings.Contains(got.Body.String(), `"found":true`) {
		t.Fatalf("matching lookup: status=%d body=%q", got.Code, got.Body.String())
	}
	if got := lookup(strings.Repeat("b", 64)); got.Code != http.StatusServiceUnavailable || strings.Contains(got.Body.String(), firstResult.Handle) {
		t.Fatalf("foreign lookup exposed handle: status=%d body=%q", got.Code, got.Body.String())
	}
	if got := lookup("bad"); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed lookup status=%d", got.Code)
	}
	if got := create(strings.Repeat("b", 64)); got.Code != http.StatusServiceUnavailable || engine.created != 1 {
		t.Fatalf("foreign binding: status=%d created=%d", got.Code, engine.created)
	}
	if got := create("bad"); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed binding status=%d", got.Code)
	}
}

type brokerHandlerTransport struct{ handler http.Handler }

func (t brokerHandlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	t.handler.ServeHTTP(response, req)
	result := response.Result()
	result.Request = req
	return result, nil
}

func TestBrokerClientBoundCreateRoundTrip(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{http: &http.Client{Transport: brokerHandlerTransport{handler: handler}}}
	binding := strings.Repeat("a", 64)
	if handle, found, err := client.LookupBound(context.Background(), 42, binding); err != nil || found || handle != "" {
		t.Fatalf("client empty lookup: handle=%q found=%v err=%v", handle, found, err)
	}
	first, created, err := client.CreateBound(context.Background(), 42, binding)
	if err != nil || !created {
		t.Fatalf("client initial bound create: created=%v err=%v", created, err)
	}
	if handle, found, err := client.LookupBound(context.Background(), 42, binding); err != nil || !found || handle != first {
		t.Fatalf("client matching lookup: handle=%q found=%v err=%v", handle, found, err)
	}
	if _, _, err := client.LookupBound(context.Background(), 42, strings.Repeat("b", 64)); err == nil || strings.Contains(err.Error(), first) {
		t.Fatalf("client foreign lookup response=%v", err)
	}
	second, fresh, err := client.CreateBound(context.Background(), 42, binding)
	if err != nil || fresh || second != first || engine.created != 1 {
		t.Fatalf("client rebound handle=%q fresh=%v err=%v created=%d", second, fresh, err, engine.created)
	}
	if _, _, err := client.CreateBound(context.Background(), 42, strings.Repeat("b", 64)); err == nil || strings.Contains(err.Error(), first) || strings.Contains(err.Error(), binding) {
		t.Fatalf("foreign binding response=%v", err)
	}
}

func TestBrokerHTTPRejectsMalformedAndOversizedRequests(t *testing.T) {
	broker, _ := New(&fakeEngine{}, testImage)
	handler, _ := newHTTPHandler(broker)
	for _, body := range []string{
		`{"campaign_id":0}`,
		`{"campaign_id":1,"extra":true}`,
		`{"campaign_id":1} {"campaign_id":2}`,
		`{"campaign_id":1` + strings.Repeat(" ", maxBrokerRequestBytes),
	} {
		got := brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes", body)
		if got.Code != http.StatusBadRequest {
			t.Errorf("body length %d: status=%d", len(body), got.Code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"campaign_id":1}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("accepted missing content type: %d", response.Code)
	}
	if got := brokerRequest(t, handler, http.MethodGet, "/v1/sandboxes", ""); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("accepted unsupported method: %d", got.Code)
	}
}

func TestBrokerHTTPOmitsFailedCommandOutput(t *testing.T) {
	engine := &fakeEngine{failure: "exec"}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	got := brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes/"+handle+"/run", `{"command":"false"}`)
	if got.Code != http.StatusServiceUnavailable || strings.Contains(got.Body.String(), "failure output") {
		t.Fatalf("failed command leaked output: %d %s", got.Code, got.Body.String())
	}
}

func TestBrokerHTTPAcceptsEncodedMaximumCommand(t *testing.T) {
	engine := &fakeEngine{}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	command := strings.Repeat("\x01", 64<<10)
	body, err := json.Marshal(struct {
		Command string `json:"command"`
	}{command})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= 128<<10 {
		t.Fatal("fixture did not exercise JSON expansion")
	}
	got := brokerRequest(t, handler, http.MethodPost, "/v1/sandboxes/"+handle+"/run", string(body))
	if got.Code != http.StatusOK || engine.executed != 1 {
		t.Fatalf("valid maximum command rejected: HTTP %d", got.Code)
	}
}

func TestBrokerHTTPArtifactAdmissionAndDigest(t *testing.T) {
	engine := &fakeEngine{}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + handle + "/artifacts/fixture.txt"
	put := func(path, contentType string, body []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, tc := range []struct {
		path, contentType string
		body              []byte
	}{
		{path, "application/json", []byte("data")},
		{path, "application/octet-stream", nil},
		{"/v1/sandboxes/" + handle + "/artifacts/-option", "application/octet-stream", []byte("data")},
		{path, "application/octet-stream", bytes.Repeat([]byte("x"), maxArtifactBytes+1)},
	} {
		if got := put(tc.path, tc.contentType, tc.body); got.Code != http.StatusBadRequest {
			t.Errorf("accepted invalid artifact: %d", got.Code)
		}
	}
	if engine.delivered != 0 {
		t.Fatal("invalid request reached engine")
	}
	got := put(path, "application/octet-stream", []byte("synthetic"))
	var response struct{ SHA256 string }
	if err := json.Unmarshal(got.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic"))
	if got.Code != http.StatusCreated || response.SHA256 != fmt.Sprintf("%x", digest) || engine.delivered != 1 {
		t.Fatalf("artifact response: %d %s delivered=%d", got.Code, got.Body.String(), engine.delivered)
	}
}

func TestBrokerHTTPUploadAdmissionAndDigest(t *testing.T) {
	engine := &fakeEngine{}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("synthetic attachment")
	digest := sha256.Sum256(body)
	want := fmt.Sprintf("%x", digest)
	path := "/v1/sandboxes/" + handle + "/uploads/fixture.txt"
	put := func(path, contentType, hash string, contentLength int64) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body))
		request.ContentLength = contentLength
		request.Header.Set("Content-Type", contentType)
		request.Header.Set("X-Artex-SHA256", hash)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, tc := range []struct {
		path, contentType, hash string
		size                    int64
	}{
		{path, "application/json", want, int64(len(body))},
		{path, "application/octet-stream", "bad", int64(len(body))},
		{path, "application/octet-stream", want, -1},
		{path, "application/octet-stream", want, maxCampaignUploadBytes + 1},
		{"/v1/sandboxes/" + handle + "/uploads/.incoming", "application/octet-stream", want, int64(len(body))},
	} {
		if got := put(tc.path, tc.contentType, tc.hash, tc.size); got.Code != http.StatusBadRequest {
			t.Errorf("accepted invalid upload: %d", got.Code)
		}
	}
	if engine.uploadsDelivered != 0 {
		t.Fatal("invalid upload reached engine")
	}
	got := put(path, "application/octet-stream", want, int64(len(body)))
	if got.Code != http.StatusCreated || !bytes.Contains(got.Body.Bytes(), []byte(want)) || engine.uploadsDelivered != 1 {
		t.Fatalf("valid upload rejected: %d %s delivered=%d", got.Code, got.Body.String(), engine.uploadsDelivered)
	}
	empty := sha256.Sum256(nil)
	emptyRequest := httptest.NewRequest(http.MethodPut, "/v1/sandboxes/"+handle+"/uploads/empty.txt", bytes.NewReader(nil))
	emptyRequest.Header.Set("Content-Type", "application/octet-stream")
	emptyRequest.Header.Set("X-Artex-SHA256", fmt.Sprintf("%x", empty))
	emptyResponse := httptest.NewRecorder()
	handler.ServeHTTP(emptyResponse, emptyRequest)
	if emptyResponse.Code != http.StatusCreated || engine.uploadsDelivered != 2 {
		t.Fatalf("empty upload rejected: %d delivered=%d", emptyResponse.Code, engine.uploadsDelivered)
	}
}

func TestBrokerHTTPUploadQuotaReportsBoundedRejection(t *testing.T) {
	engine := &fakeEngine{}
	broker, err := New(engine, testImage)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newHTTPHandler(broker)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := broker.Create(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	for i := 0; i < 4; i++ {
		if err := broker.PutUpload(context.Background(), handle, fmt.Sprintf("large-%d.txt", i), strings.NewReader("synthetic"), maxCampaignUploadBytes, digest); err != nil {
			t.Fatal(err)
		}
	}
	before := engine.uploadsDelivered
	request := httptest.NewRequest(http.MethodPut, "/v1/sandboxes/"+handle+"/uploads/extra.txt", strings.NewReader("x"))
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set("X-Artex-SHA256", digest)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || engine.uploadsDelivered != before || strings.Contains(response.Body.String(), broker.owner) {
		t.Fatalf("quota response = %d body = %q delivered = %d", response.Code, response.Body.String(), engine.uploadsDelivered)
	}
}

type quotaResponseTransport struct{}

func (quotaResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusRequestEntityTooLarge,
		Body:       io.NopCloser(strings.NewReader(`{"error":"campaign upload quota exceeded"}`)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func TestBrokerClientRecognizesUploadQuota(t *testing.T) {
	client := &Client{http: &http.Client{Transport: quotaResponseTransport{}}}
	key := strings.Repeat("a", 64)
	err := client.PutUpload(context.Background(), key, "fixture.txt", strings.NewReader("x"), 1, key)
	if !errors.Is(err, ErrCampaignUploadQuota) {
		t.Fatalf("quota response: %v", err)
	}
}

func TestBrokerHTTPRunInputPreservesBytesAndRejectsSelectors(t *testing.T) {
	engine := &fakeEngine{}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 54)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + handle + "/run-input"
	for _, body := range []string{
		`{"command":"cat","input":null}`,
		`{"command":"cat","input":"eA==","campaign_id":55}`,
		`{"command":"cat","input":"not-base64"}`,
	} {
		if got := brokerRequest(t, handler, http.MethodPost, path, body); got.Code != http.StatusBadRequest {
			t.Fatalf("accepted invalid stdin request: %d %s", got.Code, got.Body.String())
		}
	}
	input := bytes.Repeat([]byte{0, 1, 255, 'x'}, maxBrokerStdinBytes/4)
	body, err := json.Marshal(struct {
		Command string `json:"command"`
		Input   []byte `json:"input"`
	}{"cat", input})
	if err != nil {
		t.Fatal(err)
	}
	got := brokerRequest(t, handler, http.MethodPost, path, string(body))
	if got.Code != http.StatusOK || !bytes.Equal(engine.lastInput, input) {
		t.Fatalf("valid binary stdin rejected: HTTP %d, received %d bytes", got.Code, len(engine.lastInput))
	}
	tooLong := append(input, 0)
	body, err = json.Marshal(struct {
		Command string `json:"command"`
		Input   []byte `json:"input"`
	}{"cat", tooLong})
	if err != nil {
		t.Fatal(err)
	}
	if got := brokerRequest(t, handler, http.MethodPost, path, string(body)); got.Code != http.StatusBadRequest {
		t.Fatalf("accepted oversized decoded stdin: HTTP %d", got.Code)
	}
}

func TestBrokerHTTPSeparatesCommandExitFromTimeout(t *testing.T) {
	engine := &fakeEngine{failure: "command-exit"}
	broker, _ := New(engine, testImage)
	handler, _ := newHTTPHandler(broker)
	handle, err := broker.Create(context.Background(), 55)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/sandboxes/" + handle + "/run"
	got := brokerRequest(t, handler, http.MethodPost, path, `{"command":"exit 7"}`)
	var result struct {
		Output   string `json:"output"`
		ExitCode int    `json:"exit_code"`
	}
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &result) != nil || result.Output != "diagnostic\n" || result.ExitCode != 7 {
		t.Fatalf("command exit response: %d %s", got.Code, got.Body.String())
	}
	engine.failure = "command-timeout"
	got = brokerRequest(t, handler, http.MethodPost, path, `{"command":"exit 7"}`)
	if got.Code != http.StatusServiceUnavailable || strings.Contains(got.Body.String(), "partial diagnostic") {
		t.Fatalf("timeout leaked command output: %d %s", got.Code, got.Body.String())
	}
}
