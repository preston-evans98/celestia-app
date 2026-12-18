package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
)

// Both signatures were captured from a disposable, ECDSA-disabled account
// using the unmodified MetaMask PQ test extension on its local Frame chain.
func TestMetaMask(t *testing.T) {
	raw, err := os.ReadFile("testdata/metamask.json")
	if err != nil {
		t.Fatal(err)
	}
	var packets []request
	if err = json.Unmarshal(raw, &packets); err != nil {
		t.Fatal(err)
	}
	if len(packets) != 2 || packets[0].Data.PrimaryType != discovery || packets[1].Data.PrimaryType != "StakeTIA" {
		t.Fatal("missing discovery/stake pair")
	}
	for _, r := range packets {
		got, err := verify(r)
		if err != nil || !got.Valid || got.Address != "celestia1pesa2n4wv088kmdqmg9hql3svesfx0yezdlsz6" {
			t.Fatalf("%s: %+v %v", r.Data.PrimaryType, got, err)
		}
	}
	reject := func(label string, r request) {
		t.Helper()
		if _, err := verify(r); err == nil {
			t.Errorf("accepted altered %s", label)
		}
	}
	r := packets[1]
	r.Account = testAccount
	reject("account", r)
	r = packets[1]
	r.ChainID = "0x2a0f1895"
	reject("chain", r)
	r = packets[1]
	r.Signature = packets[0].Signature
	reject("discovery signature for stake", r)
	r.Signature = "0x01"
	reject("short signature", r)
	for _, offset := range []int{0, 1, 21, keyOffset, proofOffset, envelopeSize - 1} {
		b, err := hexutil.Decode(packets[1].Signature)
		if err != nil {
			t.Fatal(err)
		}
		b[offset] ^= 1
		r.Signature = hexutil.Encode(b)
		reject("envelope", r)
	}
	r = packets[1]
	for _, field := range []string{"action", "from", "amount", "fee", "stakeToValidator", "network"} {
		original := r.Data.Message[field]
		r.Data.Message[field] = "altered"
		reject(field, r)
		r.Data.Message[field] = original
	}
	r.Data.Types["StakeTIA"][0].Type = "StakeTIA"
	reject("recursive types", r)
}

func TestLocalOnly(t *testing.T) {
	h := handler(nil)
	for _, origin := range []string{"", "https://example.org", "http://localhost:5184"} {
		req := httptest.NewRequest("POST", "http://"+host+"/demo-sign", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Errorf("origin %q got %d", origin, w.Code)
		}
	}
}
