package main

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
)

// store is the proxy's shared data (one per Envoy replica, shared by its worker
// threads), behind an interface so the window logic is testable without a host.
type store interface {
	Get(key string) (value []byte, cas uint32, err error)
	Set(key string, value []byte, cas uint32) error
}

type sharedStore struct{}

func (sharedStore) Get(k string) ([]byte, uint32, error) { return proxywasm.GetSharedData(k) }
func (sharedStore) Set(k string, v []byte, cas uint32) error {
	return proxywasm.SetSharedData(k, v, cas)
}

func nowSecond() int64 { return time.Now().Unix() }

// allow counts one request in key's window for second now and reports whether
// it is within limit. A window is "<second>:<count>" under one key per bucket,
// overwritten each second, so the store holds one entry per client IP, not one
// per second. Compare-and-swap retries keep concurrent workers exact.
// shortcut: entries for departed client IPs are never evicted (Envoy's local
// rate limit caps them at max_dynamic_descriptors); add an LRU before facing
// untrusted traffic with many source IPs.
func allow(s store, key string, limit int, now int64) bool {
	for attempt := 0; attempt < 8; attempt++ {
		raw, cas, err := s.Get(key)
		if err != nil && !errors.Is(err, types.ErrorStatusNotFound) {
			return true // fail open on a host error: the after-auth limit still applies
		}
		second, count := parseWindow(raw)
		if second != now {
			second, count = now, 0
		}
		if count >= limit {
			return false
		}
		next := []byte(strconv.FormatInt(second, 10) + ":" + strconv.Itoa(count+1))
		err = s.Set(key, next, cas)
		if err == nil {
			return true
		}
		if !errors.Is(err, types.ErrorStatusCasMismatch) {
			return true
		}
	}
	return true
}

func parseWindow(raw []byte) (int64, int) {
	sec, cnt, ok := strings.Cut(string(raw), ":")
	if !ok {
		return 0, 0
	}
	s, err1 := strconv.ParseInt(sec, 10, 64)
	c, err2 := strconv.Atoi(cnt)
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	return s, c
}
