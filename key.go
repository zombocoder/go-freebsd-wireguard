package wireguard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"

	"golang.org/x/crypto/curve25519"
)

// KeySize is the size in bytes of a WireGuard key.
const KeySize = 32

// Key is a Curve25519 public key. It is not secret: String, fmt and
// MarshalText print its base64 encoding.
type Key [KeySize]byte

// PrivateKey is a Curve25519 private key. It never prints itself: fmt
// with any verb, slog and String show "PrivateKey(redacted)", and
// MarshalText fails with ErrSecret so that encoding a struct that holds
// one (JSON, YAML, text) cannot write it by accident. Base64 returns the
// encoding when the caller means to reveal it. Reflection-based dumpers
// that read unexported memory are not covered.
type PrivateKey [KeySize]byte

// PresharedKey is a WireGuard preshared key, kept secret like PrivateKey.
type PresharedKey [KeySize]byte

// GeneratePrivateKey returns a new random, clamped private key.
func GeneratePrivateKey() (PrivateKey, error) {
	var k PrivateKey
	if _, err := rand.Read(k[:]); err != nil {
		return PrivateKey{}, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// GeneratePresharedKey returns a new random preshared key.
func GeneratePresharedKey() (PresharedKey, error) {
	var k PresharedKey
	if _, err := rand.Read(k[:]); err != nil {
		return PresharedKey{}, err
	}
	return k, nil
}

func parse(s string) ([KeySize]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// CorruptInputError carries an offset, never the input.
		return [KeySize]byte{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if len(b) != KeySize {
		return [KeySize]byte{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(b), KeySize)
	}
	return [KeySize]byte(b), nil
}

// ParseKey parses a standard base64 encoded public key.
func ParseKey(s string) (Key, error) {
	k, err := parse(s)
	return Key(k), err
}

// ParsePrivateKey parses a standard base64 encoded private key. Errors
// never contain the input.
func ParsePrivateKey(s string) (PrivateKey, error) {
	k, err := parse(s)
	return PrivateKey(k), err
}

// ParsePresharedKey parses a standard base64 encoded preshared key.
// Errors never contain the input.
func ParsePresharedKey(s string) (PresharedKey, error) {
	k, err := parse(s)
	return PresharedKey(k), err
}

// String returns the standard base64 encoding of k.
func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether k is all zeros.
func (k Key) IsZero() bool { return k == Key{} }

// MarshalText implements encoding.TextMarshaler.
func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *Key) UnmarshalText(text []byte) error {
	p, err := ParseKey(string(text))
	if err != nil {
		return err
	}
	*k = p
	return nil
}

// PublicKey returns the public key of k.
func (k PrivateKey) PublicKey() Key {
	pub, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		// Only possible for a wrong-length scalar or point; both are fixed.
		panic("wireguard: " + err.Error())
	}
	return Key(pub)
}

// Base64 returns the standard base64 encoding of the private key. It is
// the only way the key leaves as text; call it only to hand the key to
// its owner (a client configuration, a protected file).
func (k PrivateKey) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether k is all zeros.
func (k PrivateKey) IsZero() bool { return k == PrivateKey{} }

// Equal compares in constant time.
func (k PrivateKey) Equal(o PrivateKey) bool { return subtle.ConstantTimeCompare(k[:], o[:]) == 1 }

// String returns "PrivateKey(redacted)", or "PrivateKey(zero)" when unset.
func (k PrivateKey) String() string { return redacted("PrivateKey", k.IsZero()) }

// Format prints String for every verb (%v, %s, %x, %d, %#v, ...).
func (k PrivateKey) Format(f fmt.State, _ rune) { fmt.Fprint(f, k.String()) }

// LogValue keeps the key out of slog output.
func (k PrivateKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalText fails with ErrSecret; use Base64 to encode on purpose.
func (k PrivateKey) MarshalText() ([]byte, error) {
	return nil, fmt.Errorf("%w: PrivateKey (use Base64)", ErrSecret)
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *PrivateKey) UnmarshalText(text []byte) error {
	p, err := ParsePrivateKey(string(text))
	if err != nil {
		return err
	}
	*k = p
	return nil
}

// Base64 returns the standard base64 encoding of the preshared key; see
// PrivateKey.Base64.
func (k PresharedKey) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// IsZero reports whether k is all zeros.
func (k PresharedKey) IsZero() bool { return k == PresharedKey{} }

// Equal compares in constant time.
func (k PresharedKey) Equal(o PresharedKey) bool {
	return subtle.ConstantTimeCompare(k[:], o[:]) == 1
}

// String returns "PresharedKey(redacted)", or "PresharedKey(zero)".
func (k PresharedKey) String() string { return redacted("PresharedKey", k.IsZero()) }

// Format prints String for every verb.
func (k PresharedKey) Format(f fmt.State, _ rune) { fmt.Fprint(f, k.String()) }

// LogValue keeps the key out of slog output.
func (k PresharedKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalText fails with ErrSecret; use Base64 to encode on purpose.
func (k PresharedKey) MarshalText() ([]byte, error) {
	return nil, fmt.Errorf("%w: PresharedKey (use Base64)", ErrSecret)
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (k *PresharedKey) UnmarshalText(text []byte) error {
	p, err := ParsePresharedKey(string(text))
	if err != nil {
		return err
	}
	*k = p
	return nil
}

func redacted(name string, zero bool) string {
	if zero {
		return name + "(zero)"
	}
	return name + "(redacted)"
}
