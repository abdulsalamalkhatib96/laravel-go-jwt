package jwt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"math/big"
)

func validPublic(algorithm string, key crypto.PublicKey) bool {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return algorithm == "EdDSA" && len(k) == ed25519.PublicKeySize
	case *rsa.PublicKey:
		return algorithm == "RS256" && k != nil && k.N != nil && k.N.Sign() > 0 &&
			k.N.BitLen() >= 2048 && k.N.BitLen() <= 8192 && k.N.Bit(0) == 1 &&
			k.E >= 65537 && k.E <= 2147483647 && k.E%2 == 1
	default:
		return false
	}
}

func sameKey(a, b crypto.PublicKey) bool {
	switch k := a.(type) {
	case ed25519.PublicKey:
		return k.Equal(b)
	case *rsa.PublicKey:
		return k.Equal(b)
	default:
		return false
	}
}

func clonePublic(k crypto.PublicKey) crypto.PublicKey {
	switch v := k.(type) {
	case ed25519.PublicKey:
		return append(ed25519.PublicKey(nil), v...)
	case *rsa.PublicKey:
		return &rsa.PublicKey{N: new(big.Int).Set(v.N), E: v.E}
	default:
		return nil
	}
}

// Keyring is immutable. To rotate keys, build a replacement service/ring and
// atomically replace the application-owned reference.
type Keyring struct {
	keys map[string]crypto.PublicKey
}

func NewKeyring(algorithm string, keys map[string]crypto.PublicKey) (*Keyring, error) {
	if len(keys) == 0 || len(keys) > 64 {
		return nil, ErrConfig
	}
	r := &Keyring{keys: make(map[string]crypto.PublicKey, len(keys))}
	for kid, key := range keys {
		if !identifier(kid, 128) || !validPublic(algorithm, key) {
			return nil, ErrConfig
		}
		r.keys[kid] = clonePublic(key)
	}
	return r, nil
}

func (r *Keyring) Lookup(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, ok := r.keys[kid]
	if !ok {
		return nil, ErrUnknownKey
	}
	return clonePublic(key), nil
}
