package main

import (
	"testing"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
)

type memStore struct {
	data map[string][]byte
	cas  map[string]uint32
	// conflicts: how many Sets fail with a CAS mismatch before succeeding.
	conflicts int
}

func newMem() *memStore { return &memStore{data: map[string][]byte{}, cas: map[string]uint32{}} }

func (m *memStore) Get(k string) ([]byte, uint32, error) {
	v, ok := m.data[k]
	if !ok {
		return nil, m.cas[k], types.ErrorStatusNotFound
	}
	return v, m.cas[k], nil
}

func (m *memStore) Set(k string, v []byte, cas uint32) error {
	if m.conflicts > 0 {
		m.conflicts--
		m.cas[k]++
		return types.ErrorStatusCasMismatch
	}
	if cas != m.cas[k] {
		return types.ErrorStatusCasMismatch
	}
	m.data[k] = v
	m.cas[k]++
	return nil
}

func TestAllowWindow(t *testing.T) {
	s := newMem()
	for i := 0; i < 3; i++ {
		if !allow(s, "ip:1", 3, 100) {
			t.Fatalf("request %d within the limit was denied", i+1)
		}
	}
	if allow(s, "ip:1", 3, 100) {
		t.Fatal("4th request in the same second was allowed with limit 3")
	}
	if !allow(s, "ip:2", 3, 100) {
		t.Fatal("another key shares the bucket")
	}
	if !allow(s, "ip:1", 3, 101) {
		t.Fatal("the window did not reset on the next second")
	}
}

func TestAllowRetriesCASConflicts(t *testing.T) {
	s := newMem()
	s.conflicts = 3
	if !allow(s, "k", 1, 5) {
		t.Fatal("first request denied after CAS conflicts")
	}
	if allow(s, "k", 1, 5) {
		t.Fatal("second request allowed with limit 1: a conflict double-counted or lost the write")
	}
}

func TestHostOnly(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1:5555": "10.0.0.1", "[fd00::1]:80": "fd00::1", "10.0.0.2": "10.0.0.2", "fd00::2": "fd00::2"} {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProblemIsJSONWithEscapedValues(t *testing.T) {
	body := problem(`/a"b`, "id-1")
	if want := `"instance":"/a\"b"`; !contains(body, want) {
		t.Fatalf("path not escaped: %s", body)
	}
	if !contains(body, `"code":"HYPERFLEET-LMT-001"`) {
		t.Fatalf("missing problem code: %s", body)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (stringIndex(s, sub) >= 0) }

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestParseConfigLowercasesStrip(t *testing.T) {
	cfg, err := parseConfig([]byte(`{"strip":["X-Wristband"],"beforeAuth":[{"sourceIP":true,"requests":20}],"rateLimitBody":true}`))
	if err != nil || cfg.Strip[0] != "x-wristband" || cfg.BeforeAuth[0].Requests != 20 || !cfg.RateLimitBody {
		t.Fatalf("unexpected config %+v (err %v)", cfg, err)
	}
}
