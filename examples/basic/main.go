// Run with go run ./examples/basic. Demonstrates ephemeral dev-only keys.
package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"

	jwt "github.com/abdulsalamalkhatib96/laravel-go-jwt"
	"github.com/abdulsalamalkhatib96/laravel-go-jwt/store/memory"
)

func main() {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal("key generation failed")
	}
	cfg := jwt.DefaultConfig("demo-issuer", "demo-api")
	cfg.TrustProfileID = "demo-domain"
	cfg.ActiveKID = "demo"
	cfg.RevocationMode = jwt.Online
	ring, err := jwt.NewKeyring(cfg.Algorithm, map[string]crypto.PublicKey{"demo": pub})
	if err != nil {
		log.Fatal(err)
	}
	service, err := jwt.New(cfg, jwt.WithSigner(priv), jwt.WithKeys(ring), jwt.WithStore(memory.New()), jwt.WithSubjectValidator(jwt.SubjectValidatorFunc(func(_ context.Context, subject string) error {
		if subject != "demo-user" {
			return jwt.ErrRevoked
		}
		return nil
	})))
	if err != nil {
		log.Fatal(err)
	}
	pair, err := service.IssuePair(ctx, "demo-user")
	if err != nil {
		log.Fatal(err)
	}
	claims, err := service.Verify(ctx, pair.AccessToken)
	if err != nil {
		log.Fatal(err)
	}
	if _, err = service.Rotate(ctx, pair.RefreshToken); err != nil {
		log.Fatal(err)
	}
	if err = service.RevokeSession(ctx, claims.SessionID); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Issued, verified, rotated and revoked session; no tokens printed.")
}
