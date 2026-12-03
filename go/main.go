// a2a-go resolver + verifier against the dual-signed vectors, and an
// independent RFC 9964 check of the ML-DSA-44 signature with crypto/mldsa.
package main

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"github.com/a2aproject/a2a-go/v2/a2aclient/agentcard"
	"github.com/a2aproject/a2a-go/v2/a2acrypto"
)

const jku = "https://agent.example.com/.well-known/jwks.json"

var dir = "../vectors"

type fileRT struct{ jwks string }

func (f fileRT) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := os.ReadFile(filepath.Join(dir, f.jwks))
	return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{"Content-Type": {"application/json"}}, Request: r}, nil
}

func checkMLDSA() {
	var card struct {
		Signatures []struct{ Protected, Signature string } `json:"signatures"`
	}
	b, _ := os.ReadFile(filepath.Join(dir, "card-mldsa44-only.json"))
	json.Unmarshal(b, &card)
	var set struct{ Keys []map[string]string `json:"keys"` }
	jb, _ := os.ReadFile(filepath.Join(dir, "jwks-both.json"))
	json.Unmarshal(jb, &set)
	var pubB []byte
	for _, k := range set.Keys {
		if k["kty"] == "AKP" {
			pubB, _ = base64.RawURLEncoding.DecodeString(k["pub"])
		}
	}
	payload, _ := os.ReadFile(filepath.Join(dir, "canonical-payload.json"))
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pubB)
	if err != nil {
		fmt.Println("go-crypto/mldsa | bad key", err)
		return
	}
	s := card.Signatures[0]
	sig, _ := base64.RawURLEncoding.DecodeString(s.Signature)
	input := s.Protected + "." + base64.RawURLEncoding.EncodeToString(payload)
	fmt.Println("go crypto/mldsa independent check of the ML-DSA-44 card signature:", errStr(mldsa.Verify(pk, []byte(input), sig, nil)))
}

func errStr(err error) string {
	if err == nil {
		return "PASS"
	}
	return "FAIL " + err.Error()
}

func main() {
	checkMLDSA()
	cards := []string{"card-es256-only.json", "card-mldsa44-only.json", "card-es256-then-mldsa44.json", "card-mldsa44-then-es256.json", "card-es256-broken-mldsa44-good.json"}
	for _, jw := range []string{"jwks-es256-only.json", "jwks-both.json", "jwks-mldsa44-first.json"} {
		for _, c := range cards {
			body, _ := os.ReadFile(filepath.Join(dir, c))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write(body)
			}))
			kr := a2acrypto.NewJWKSKeyResolver(&http.Client{Transport: fileRT{jw}}, []string{jku})
			res := agentcard.NewResolver(srv.Client())
			res.Verifier = a2acrypto.NewVerifier(a2acrypto.VerifierConfig{KeyResolver: kr})
			_, err := res.Resolve(context.Background(), srv.URL)
			srv.Close()
			r := errStr(err)
			if len(r) > 160 {
				r = r[:160] + "..."
			}
			fmt.Printf("go | %s | JWKSKeyResolver | %s | %s\n", jw, c, r)
		}
	}
}
