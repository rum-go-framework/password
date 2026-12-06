package password

import (
	"errors"
	"strings"
	"testing"
)

// legacyHash was produced by github.com/4Sigma/rum/crypto/phc (default config)
// for legacyPassword. Existing production databases hold hashes in this format.
const (
	legacyPassword = "correct horse battery staple"
	legacyHash     = "$argon2id$v=19$m=65536,t=3,p=2$+A42Aqj4KXBrPudPBA1H+A$k1Sh+X0NytPDxZIuPl6gu8VSHxO+gTIvNi7lMKqPUDI"
)

// fast keeps tests quick; DefaultParams is exercised once below.
var fast = Params{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

func TestVerifyLegacyHash(t *testing.T) {
	tests := []struct {
		password string
		want     bool
	}{
		{legacyPassword, true},
		{"wrong", false},
		{"", false},
	}
	for _, tt := range tests {
		got, err := Verify(legacyHash, tt.password)
		if err != nil || got != tt.want {
			t.Errorf("Verify(legacy, %q) = %v, %v; want %v, nil", tt.password, got, err, tt.want)
		}
	}
}

func TestHashFormatAndRoundTrip(t *testing.T) {
	enc, err := Hash("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=3,p=2$") || strings.Count(enc, "$") != 5 {
		t.Fatalf("unexpected format: %s", enc)
	}
	if parts := strings.Split(enc, "$"); strings.Contains(parts[4]+parts[5], "=") {
		t.Errorf("salt/hash must be unpadded: %s", enc)
	}
	if ok, err := Verify(enc, "s3cret"); !ok || err != nil {
		t.Errorf("Verify right password = %v, %v", ok, err)
	}
	if ok, err := Verify(enc, "other"); ok || err != nil {
		t.Errorf("Verify wrong password = %v, %v", ok, err)
	}
	if NeedsRehash(enc, DefaultParams) {
		t.Error("fresh default hash should not need rehash")
	}
}

func TestHashSaltsDiffer(t *testing.T) {
	a, _ := HashWithParams(fast, "pw")
	b, _ := HashWithParams(fast, "pw")
	if a == b {
		t.Error("two hashes of the same password are identical")
	}
}

func TestHashWithParamsRejectsBadParams(t *testing.T) {
	for _, p := range []Params{
		{},
		{Memory: 8, Iterations: 0, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		{Memory: 8, Iterations: 1, Parallelism: 0, SaltLength: 16, KeyLength: 32},
		{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 0, KeyLength: 32},
		{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 0},
		{Memory: maxMemory + 1, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
	} {
		if _, err := HashWithParams(p, "pw"); err == nil {
			t.Errorf("HashWithParams(%+v) succeeded", p)
		}
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	const salt, key = "c2FsdHNhbHRzYWx0", "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5"
	tests := []struct {
		name    string
		encoded string
		wantErr error
	}{
		{"empty", "", ErrInvalidHash},
		{"not phc", "plaintext", ErrInvalidHash},
		{"argon2i", "$argon2i$v=19$m=8,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"bcrypt", "$2a$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz0123", ErrInvalidHash},
		{"too few segments", "$argon2id$v=19$m=8,t=1,p=1$" + salt, ErrInvalidHash},
		{"too many segments", "$argon2id$v=19$m=8,t=1,p=1$" + salt + "$" + key + "$x", ErrInvalidHash},
		{"leading garbage", "x$argon2id$v=19$m=8,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"bad version syntax", "$argon2id$19$m=8,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"old version", "$argon2id$v=16$m=8,t=1,p=1$" + salt + "$" + key, ErrIncompatibleVersion},
		{"bad params syntax", "$argon2id$v=19$m=8,t=1$" + salt + "$" + key, ErrInvalidHash},
		{"bad salt", "$argon2id$v=19$m=8,t=1,p=1$!!!$" + key, ErrInvalidHash},
		{"padded salt", "$argon2id$v=19$m=8,t=1,p=1$c2FsdA==$" + key, ErrInvalidHash},
		{"bad key", "$argon2id$v=19$m=8,t=1,p=1$" + salt + "$!!!", ErrInvalidHash},
		{"empty key", "$argon2id$v=19$m=8,t=1,p=1$" + salt + "$", ErrInvalidHash},
		{"memory too large", "$argon2id$v=19$m=4194305,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"iterations too large", "$argon2id$v=19$m=8,t=101,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"zero iterations", "$argon2id$v=19$m=8,t=0,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"zero parallelism", "$argon2id$v=19$m=8,t=1,p=0$" + salt + "$" + key, ErrInvalidHash},
		{"version trailing junk", "$argon2id$v=19junk$m=8,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"version leading zero", "$argon2id$v=019$m=8,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"params trailing junk", "$argon2id$v=19$m=8,t=1,p=1junk$" + salt + "$" + key, ErrInvalidHash},
		{"params leading zero", "$argon2id$v=19$m=08,t=1,p=1$" + salt + "$" + key, ErrInvalidHash},
		{"empty salt", "$argon2id$v=19$m=8,t=1,p=1$$" + key, ErrInvalidHash},
		{"trailing newline", "$argon2id$v=19$m=8,t=1,p=1$" + salt + "$" + key + "\n", ErrInvalidHash},
		{"newline in salt", "$argon2id$v=19$m=8,t=1,p=1$" + salt + "\n$" + key, ErrInvalidHash},
		{"embedded CRLF", "$argon2id$v=19$m=8,t=1,p=1$c2FsdH\r\nNhbHRzYWx0$" + key, ErrInvalidHash},
		{"parallelism overflows uint8", "$argon2id$v=19$m=8,t=1,p=256$" + salt + "$" + key, ErrInvalidHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, err := Verify(tt.encoded, "pw")
			if ok || !errors.Is(err, tt.wantErr) {
				t.Errorf("Verify = %v, %v; want false, %v", ok, err, tt.wantErr)
			}
			if !NeedsRehash(tt.encoded, DefaultParams) {
				t.Error("NeedsRehash = false for unusable hash")
			}
		})
	}
}

func TestVerifyAcceptsBoundaryParams(t *testing.T) {
	p := Params{Memory: 8, Iterations: maxIterations, Parallelism: 255, SaltLength: 8, KeyLength: 1}
	enc, err := HashWithParams(p, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := Verify(enc, "pw"); !ok || err != nil {
		t.Errorf("Verify = %v, %v", ok, err)
	}
}

func TestNeedsRehash(t *testing.T) {
	enc, err := HashWithParams(fast, "pw")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		p    Params
		want bool
	}{
		{"same", fast, false},
		{"memory", Params{Memory: 16, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, true},
		{"iterations", Params{Memory: 8, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32}, true},
		{"parallelism", Params{Memory: 8, Iterations: 1, Parallelism: 2, SaltLength: 16, KeyLength: 32}, true},
		{"salt length", Params{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 8, KeyLength: 32}, true},
		{"key length", Params{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 16}, true},
	}
	for _, tt := range tests {
		if got := NeedsRehash(enc, tt.p); got != tt.want {
			t.Errorf("%s: NeedsRehash = %v, want %v", tt.name, got, tt.want)
		}
	}
	if !NeedsRehash(legacyHash, fast) {
		t.Error("legacy hash with default params should need rehash against fast params")
	}
	if NeedsRehash(legacyHash, DefaultParams) {
		t.Error("legacy hash was made with DefaultParams")
	}
}
