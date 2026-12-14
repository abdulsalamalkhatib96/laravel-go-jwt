package jwt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// strictObject rejects duplicate keys at every depth, multiple JSON values,
// non-object roots and excessive nesting, before delegating JOSE to jwt/v5.
func strictObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := readValue(d, 0)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrInvalid
	}
	return m, nil
}

func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 24 {
		return nil, ErrInvalid
	}
	t, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, ErrInvalid
			}
			k, ok := key.(string)
			if !ok {
				return nil, ErrInvalid
			}
			if _, exists := m[k]; exists {
				return nil, ErrInvalid
			}
			v, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return nil, ErrInvalid
		}
		return m, nil
	case json.Delim('['):
		var a []any
		for d.More() {
			v, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return nil, ErrInvalid
		}
		return a, nil
	default:
		if _, ok := t.(json.Delim); ok {
			return nil, ErrInvalid
		}
		return t, nil
	}
}

func preflight(raw string, cfg Config) (map[string]any, string, error) {
	if len(raw) == 0 || len(raw) > cfg.MaxTokenBytes || strings.ContainsAny(raw, " \t\r\n=") {
		return nil, "", ErrInvalid
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || len(parts[0]) > 2048 || parts[2] == "" {
		return nil, "", ErrInvalid
	}
	h, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return nil, "", ErrInvalid
	}
	p, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return nil, "", ErrInvalid
	}
	if !json.Valid(h) || !json.Valid(p) {
		return nil, "", ErrInvalid
	}
	head, err := strictObject(h)
	if err != nil {
		return nil, "", err
	}
	// Fail closed on every extension header (crit, jku, x5u, jwk, etc.).
	for k := range head {
		if k != "alg" && k != "kid" && k != "typ" {
			return nil, "", ErrInvalid
		}
	}
	kid, ok := head["kid"].(string)
	if !ok || !identifier(kid, 128) || head["alg"] != cfg.Algorithm || head["typ"] != cfg.Type {
		return nil, "", ErrInvalid
	}
	claims, err := strictObject(p)
	return claims, kid, err
}

func numericDate(v any) (time.Time, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || i <= 0 || i > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(i, 0).UTC(), true
}

// Bearer accepts exactly one Authorization field with exactly one ASCII space.
// It never reads query strings or cookies.
func Bearer(values []string, max int) (string, error) {
	if len(values) != 1 || max <= 0 || len(values[0]) > max+7 {
		return "", ErrInvalid
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || value == "" ||
		strings.ContainsAny(value, " ,\t\r\n") {
		return "", ErrInvalid
	}
	return value, nil
}
