// jwt-purge removes one bounded batch of expired PostgreSQL session families.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	store "github.com/abdulsalamalkhatib96/laravel-go-jwt/store/sql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	batch := flag.Int("batch", 100, "maximum expired families to purge (1-1000)")
	flag.Parse()
	dsn := os.Getenv("JWT_DATABASE_URL")
	if dsn == "" || *batch < 1 || *batch > 1000 {
		log.Fatal("JWT_DATABASE_URL and valid batch required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatal("database configuration failed")
	}
	defer db.Close()
	p, err := store.NewPostgres(db)
	if err != nil {
		log.Fatal("store configuration failed")
	}
	n, err := p.Purge(ctx, time.Now().UTC(), *batch)
	if err != nil {
		log.Fatal("purge failed; inspect database health without logging secrets")
	}
	fmt.Printf("Purged %d expired families\n", n)
}
