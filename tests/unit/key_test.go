package unit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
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
	var priv wireguard.PrivateKey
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
	for _, k := range []wireguard.PrivateKey{a, b} {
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
	priv, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	k := priv.PublicKey()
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

// TestSecretsNeverPrint: private and preshared keys reach no output
// unless Base64 is called.
func TestSecretsNeverPrint(t *testing.T) {
	priv, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wireguard.GeneratePresharedKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	sec := wireguard.Secrets{PrivateKey: priv, PresharedKeys: map[wireguard.Key]wireguard.PresharedKey{pub: psk}}
	cfg := wireguard.Config{PrivateKey: &priv, Peers: []wireguard.PeerConfig{{PublicKey: pub, PresharedKey: &psk}}}
	other, err := wireguard.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cc := wireguard.ClientConfig{Interface: wireguard.ClientInterface{PrivateKey: priv},
		Peers: []wireguard.ClientPeer{{PublicKey: other.PublicKey(), PresharedKey: &psk}}}

	leaks := func(out string) bool {
		for _, k := range [][]byte{priv[:], psk[:]} {
			for _, enc := range []string{base64.StdEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k),
				base64.URLEncoding.EncodeToString(k), hex.EncodeToString(k), strings.ToUpper(hex.EncodeToString(k)),
				fmt.Sprint(k), fmt.Sprintf("%d", k[:4])} {
				if strings.Contains(out, strings.Trim(enc, "[]")) {
					return true
				}
			}
		}
		return false
	}
	var outs []string
	for _, v := range []any{priv, &priv, psk, &psk, sec, &sec, cfg, &cfg, cfg.Peers, cc, &cc} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q", "%T %v"} {
			outs = append(outs, fmt.Sprintf(f, v))
		}
		outs = append(outs, fmt.Sprint(v), fmt.Sprintln(v))
	}
	outs = append(outs, priv.String(), psk.String())
	var logBuf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&logBuf, nil), slog.NewJSONHandler(&logBuf, nil)} {
		l := slog.New(h)
		l.Info("keys", "priv", priv, "psk", psk, "secrets", sec, "config", cfg)
	}
	outs = append(outs, logBuf.String())
	for i, o := range outs {
		if leaks(o) {
			t.Errorf("output %d leaks a key: %s", i, o)
		}
	}
	if !strings.Contains(fmt.Sprint(priv), "PrivateKey(redacted)") || fmt.Sprint(wireguard.PrivateKey{}) != "PrivateKey(zero)" {
		t.Errorf("String: %v %v", priv, wireguard.PrivateKey{})
	}

	// Implicit encodings fail instead of writing the key.
	for _, v := range []any{priv, psk, sec, cfg} {
		if b, err := json.Marshal(v); !errors.Is(err, wireguard.ErrSecret) || leaks(string(b)) {
			t.Errorf("json.Marshal(%T) = %s, %v", v, b, err)
		}
	}
	// Explicit ones work, and the client file has them by design.
	if back, err := wireguard.ParsePrivateKey(priv.Base64()); err != nil || !back.Equal(priv) || back.PublicKey() != pub {
		t.Errorf("Base64 round trip: %v", err)
	}
	if back, err := wireguard.ParsePresharedKey(psk.Base64()); err != nil || !back.Equal(psk) {
		t.Errorf("preshared Base64 round trip: %v", err)
	}
	file, err := cc.MarshalText()
	if err != nil || !strings.Contains(string(file), "PrivateKey = "+priv.Base64()+"\n") ||
		!strings.Contains(string(file), "PresharedKey = "+psk.Base64()+"\n") {
		t.Errorf("client file: %v\n%s", err, file)
	}

	// Parsing works for configuration files, and errors never echo input.
	type in struct {
		P wireguard.PrivateKey
		S wireguard.PresharedKey
	}
	var got in
	if err := json.Unmarshal([]byte(`{"P":"`+priv.Base64()+`","S":"`+psk.Base64()+`"}`), &got); err != nil || !got.P.Equal(priv) || !got.S.Equal(psk) {
		t.Errorf("unmarshal: %v", err)
	}
	bad := priv.Base64()[:40] + "!!!"
	if _, err := wireguard.ParsePrivateKey(bad); !errors.Is(err, wireguard.ErrInvalidKey) || strings.Contains(err.Error(), bad[:20]) {
		t.Errorf("parse error %v", err)
	}
}
