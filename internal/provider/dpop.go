package provider

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"
)

// dpop signs DPoP proofs (RFC 9449 section 4) for one broker token with the proof key the broker
// bound it to. It holds the key in memory alone, as the token's slot does.
type dpop struct {
	key    *ecdsa.PrivateKey
	header string
	ath    string
}

// newDPoP returns the prover of token, bound to key, whose public JWK is jwk.
func newDPoP(key *ecdsa.PrivateKey, jwk, token string) *dpop {
	sum := sha256.Sum256([]byte(token))
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","jwk":` + jwk + `,"typ":"dpop+jwt"}`))
	return &dpop{key: key, header: header, ath: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// Prove returns a DPoP proof JWT for a request of method to uri at now: its htm, htu, iat, a jti
// of 128 random bits, ath, the hash of the token, and nonce when it is not empty, signed with
// ES256.
func (d *dpop) Prove(method, uri, nonce string, now time.Time) (string, error) {
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		ATH   string `json:"ath"`
		Nonce string `json:"nonce,omitempty"`
	}{base64.RawURLEncoding.EncodeToString(jti[:]), method, uri, now.Unix(), d.ath, nonce})
	if err != nil {
		return "", err
	}
	signing := d.header + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, d.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
