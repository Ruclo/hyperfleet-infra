// hyperfleet-gateway-filter: the gateway features Kuadrant cannot express,
// loaded into the Istio gateway with a WasmPlugin (Red Hat supports the
// WasmPlugin API, not the module). Istio places WasmPlugins ahead of Kuadrant's
// wasm-shim (which Kuadrant inserts just before the router), so on the request
// path this runs before authentication, and on the response path it sees every
// reply the shim or Limitador generates:
//
//   - strip: client-supplied copies of the headers Authorino sets are removed
//     before anything else sees them;
//   - beforeAuth: per-replica fixed one-second windows keyed on the source IP
//     or on a missing header, so requests Authorino later denies are counted;
//   - every 429 generated inside the gateway (this filter's or Kuadrant's) gets
//     the rate-limit problem body and Retry-After; an upstream's own 429 passes
//     through untouched.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
)

type rule struct {
	SourceIP      bool   `json:"sourceIP"`
	MissingHeader string `json:"missingHeader"`
	Requests      int    `json:"requests"`
}

type config struct {
	Strip      []string `json:"strip"`
	BeforeAuth []rule   `json:"beforeAuth"`
	// RateLimitBody: rewrite gateway-generated 429s into the problem response.
	RateLimitBody bool `json:"rateLimitBody"`
}

func main() {}

func init() { proxywasm.SetVMContext(&vmContext{}) }

type vmContext struct{ types.DefaultVMContext }

func (*vmContext) NewPluginContext(uint32) types.PluginContext { return &pluginContext{} }

type pluginContext struct {
	types.DefaultPluginContext
	cfg config
}

func (p *pluginContext) OnPluginStart(size int) types.OnPluginStartStatus {
	if size == 0 {
		return types.OnPluginStartStatusOK
	}
	data, err := proxywasm.GetPluginConfiguration()
	if err != nil {
		proxywasm.LogCriticalf("read plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}
	cfg, err := parseConfig(data)
	if err != nil {
		proxywasm.LogCriticalf("invalid plugin configuration: %v", err)
		return types.OnPluginStartStatusFailed
	}
	p.cfg = cfg
	return types.OnPluginStartStatusOK
}

func parseConfig(data []byte) (config, error) {
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	for i := range cfg.Strip {
		cfg.Strip[i] = strings.ToLower(cfg.Strip[i])
	}
	return cfg, nil
}

func (p *pluginContext) NewHttpContext(uint32) types.HttpContext {
	return &httpContext{cfg: &p.cfg}
}

type httpContext struct {
	types.DefaultHttpContext
	cfg *config
	// rewrite: this response is a gateway-generated 429 whose body is replaced.
	rewrite bool
	path    string
	reqID   string
}

func (h *httpContext) OnHttpRequestHeaders(int, bool) types.Action {
	for _, name := range h.cfg.Strip {
		_ = proxywasm.RemoveHttpRequestHeader(name)
	}
	h.path, _ = proxywasm.GetHttpRequestHeader(":path")
	if i := strings.IndexByte(h.path, '?'); i >= 0 {
		h.path = h.path[:i]
	}
	h.reqID, _ = proxywasm.GetHttpRequestHeader("x-request-id")
	now := nowSecond()
	for i, r := range h.cfg.BeforeAuth {
		key, ok := bucketKey(i, r)
		if !ok {
			continue
		}
		if !allow(sharedStore{}, key, r.Requests, now) {
			_ = proxywasm.SendHttpResponse(429, problemHeaders(), []byte(problem(h.path, h.reqID)), -1)
			return types.ActionPause
		}
	}
	return types.ActionContinue
}

// bucketKey names the window a rule counts this request in; ok is false when the
// rule does not apply (a missingHeader rule on a request that has the header).
func bucketKey(i int, r rule) (string, bool) {
	if r.SourceIP {
		addr, err := proxywasm.GetProperty([]string{"source", "address"})
		if err != nil {
			return "", false
		}
		return "ip:" + hostOnly(string(addr)), true
	}
	if r.MissingHeader != "" {
		v, err := proxywasm.GetHttpRequestHeader(r.MissingHeader)
		if err == nil && strings.TrimSpace(v) != "" {
			return "", false
		}
		return "missing:" + strconv.Itoa(i), true
	}
	return "", false
}

func hostOnly(addr string) string {
	if strings.HasPrefix(addr, "[") {
		if i := strings.Index(addr, "]"); i > 0 {
			return addr[1:i]
		}
	}
	if i := strings.LastIndexByte(addr, ':'); i > 0 && strings.Count(addr, ":") == 1 {
		return addr[:i]
	}
	return addr
}

func (h *httpContext) OnHttpResponseHeaders(int, bool) types.Action {
	if !h.cfg.RateLimitBody {
		return types.ActionContinue
	}
	status, _ := proxywasm.GetHttpResponseHeader(":status")
	if status != "429" {
		return types.ActionContinue
	}
	// An upstream's own 429 keeps its body and headers.
	if details, err := proxywasm.GetProperty([]string{"response", "code_details"}); err == nil && string(details) == "via_upstream" {
		return types.ActionContinue
	}
	h.rewrite = true
	_ = proxywasm.RemoveHttpResponseHeader("content-length")
	_ = proxywasm.ReplaceHttpResponseHeader("content-type", "application/problem+json")
	_ = proxywasm.ReplaceHttpResponseHeader("retry-after", "1")
	return types.ActionContinue
}

func (h *httpContext) OnHttpResponseBody(_ int, endOfStream bool) types.Action {
	if !h.rewrite {
		return types.ActionContinue
	}
	if !endOfStream {
		return types.ActionPause
	}
	_ = proxywasm.ReplaceHttpResponseBody([]byte(problem(h.path, h.reqID)))
	return types.ActionContinue
}

func problemHeaders() [][2]string {
	return [][2]string{{"content-type", "application/problem+json"}, {"retry-after", "1"}}
}

func problem(path, reqID string) string {
	q := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	return fmt.Sprintf(`{"type":"https://api.hyperfleet.io/errors/rate-limit-exceeded","title":"Rate Limit Exceeded","status":429,"code":"HYPERFLEET-LMT-001","instance":%s,"timestamp":%s,"trace_id":%s}`,
		q(path), q(time.Now().UTC().Format(time.RFC3339)), q(reqID))
}
