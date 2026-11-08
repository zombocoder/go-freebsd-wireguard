package unit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	wireguard "github.com/zombocoder/go-freebsd-wireguard"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 7748 section 6.1, Alice.
func TestPublicKeyVector(t *testing.T) {
	var priv wireguard.Key
	copy(priv[:], mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	want := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got := priv.PublicKey()
	if !bytes.Equal(got[:], want) {
		t.Fatalf("public key = %x, want %x", got[:], want)
	}
}

func TestGeneratePrivateKeyClamped(t *testing.T) {
	a, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []wireguard.Key{a, b} {
		if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
			t.Fatalf("key not clamped: %x", k[:])
		}
		if k.IsZero() {
			t.Fatal("key is zero")
		}
	}
	if a == b {
		t.Fatal("two generated keys are equal")
	}
}

func TestGeneratePresharedKey(t *testing.T) {
	k, err := wireguard.GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	if k.IsZero() {
		t.Fatal("key is zero")
	}
}

func TestParseKeyRoundTrip(t *testing.T) {
	k, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := wireguard.ParseKey(k.String())
	if err != nil {
		t.Fatal(err)
	}
	if got != k {
		t.Fatalf("round trip = %v, want %v", got, k)
	}

	type s struct{ K wireguard.Key }
	data, err := json.Marshal(s{k})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"K":"` + k.String() + `"}`; string(data) != want {
		t.Fatalf("json = %s, want %s", data, want)
	}
	var back s
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.K != k {
		t.Fatal("json round trip mismatch")
	}
}

func TestParseKeyInvalid(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString
	for _, in := range []string{"", "not-base64!", enc(make([]byte, 31)), enc(make([]byte, 33))} {
		if _, err := wireguard.ParseKey(in); !errors.Is(err, wireguard.ErrInvalidKey) {
			t.Errorf("ParseKey(%q) err = %v, want ErrInvalidKey", in, err)
		}
	}
}

func TestUnmarshalTextInvalid(t *testing.T) {
	type s struct{ K wireguard.Key }
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	for _, in := range []string{`{"K":"not-base64!"}`, `{"K":"` + short + `"}`, `{"K":""}`} {
		var v s
		err := json.Unmarshal([]byte(in), &v)
		if !errors.Is(err, wireguard.ErrInvalidKey) {
			t.Errorf("json.Unmarshal(%s) err = %v, want ErrInvalidKey", in, err)
		}
		if !v.K.IsZero() {
			t.Errorf("json.Unmarshal(%s) modified the key: %v", in, v.K)
		}
	}
}
