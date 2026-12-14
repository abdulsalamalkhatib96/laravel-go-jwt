package jwt

import (
	"testing"
)

func TestStrictObjectRejectsDuplicateKeys(t *testing.T) {
	for _, input := range []string{`{"iss":"a","iss":"b"}`, `{"kid":"a","\u006b\u0069\u0064":"b"}`, `{"nested":{"sub":"a","sub":"b"}}`} {
		if _, err := strictObject([]byte(input)); err == nil {
			t.Fatal("duplicate JSON member accepted")
		}
	}
}

func FuzzJWKSParser(f *testing.F) {
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kid":"k","kty":"OKP","crv":"Ed25519","x":""}]}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) <= 256*1024 {
			_, _ = parseJWKS(input, "EdDSA")
			_, _ = parseJWKS(input, "RS256")
		}
	})
}
