package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
)

const host = "127.0.0.1:5184"

func demoSign(k *pq.PrivateKey, r request) (string, error) {
	if r.Account != testAccount || r.ChainID != "0x539" || r.Signature != "" {
		return "", errors.New("expected local test wallet")
	}
	key := k.PublicKey()
	addr, err := address(key)
	if err != nil {
		return "", err
	}
	if r.Data.PrimaryType != discovery && r.Data.Message["from"] != addr {
		return "", errors.New("wrong test sender")
	}
	digest, err := r.digest()
	if err != nil {
		return "", err
	}
	sig, err := k.Sign(padded(digest))
	if err != nil {
		return "", err
	}
	b := append([]byte{1}, verifier[:]...)
	b = append(b, crypto.Keccak256(key)...)
	b = append(b, key...)
	return hexutil.Encode(append(b, sig...)), nil
}

func handler(k *pq.PrivateKey) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServer(http.Dir("dist")))
	busy := make(chan struct{}, 1)
	api := func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Origin") != "http://"+host || req.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "local JSON requests only", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			http.Error(w, `{"error":"Verifier busy"}`, 429)
			return
		}
		var r request
		d := json.NewDecoder(http.MaxBytesReader(w, req.Body, 24<<10))
		d.DisallowUnknownFields()
		var out any
		var err error
		if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF {
			err = errors.New("invalid request")
		} else if req.URL.Path == "/demo-sign" {
			var sig string
			sig, err = demoSign(k, r)
			out = map[string]string{"signature": sig}
		} else {
			out, err = verify(r)
		}
		if err != nil {
			w.WriteHeader(400)
			out = map[string]string{"error": err.Error()}
		}
		_ = json.NewEncoder(w).Encode(out)
	}
	mux.HandleFunc("POST /verify", api)
	mux.HandleFunc("POST /demo-sign", api)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != host {
			http.Error(w, "wrong host", 403)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, req)
	})
}

func main() {
	seed := make([]byte, pq.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		log.Fatal(err)
	}
	k, err := pq.GenerateKey(seed, pq.Standard)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Local PQ signing demo at http://%s/ (disposable key, no broadcast)\n", host)
	s := http.Server{Addr: host, Handler: handler(k), ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	log.Fatal(s.ListenAndServe())
}
