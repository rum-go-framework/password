// Package password hashes and verifies passwords with Argon2id, encoded as PHC
// strings: $argon2id$v=19$m=<KiB>,t=<iterations>,p=<lanes>$<salt>$<hash>.
//
// The encoding is byte-compatible with hashes already stored by
// github.com/4Sigma/rum/crypto/phc.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	// ErrInvalidHash means the encoded hash is malformed or out of bounds.
	ErrInvalidHash = errors.New("password: invalid encoded hash")
	// ErrIncompatibleVersion means the hash uses another Argon2 version.
	ErrIncompatibleVersion = errors.New("password: incompatible argon2 version")
)

// Params are the Argon2id cost parameters.
type Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultParams are the parameters used by Hash.
var DefaultParams = Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32}

// Upper bounds applied when decoding. Verify runs with whatever the stored hash
// claims, so without them a tampered hash could force a huge allocation or
// run time.
const (
	maxMemory     = 1 << 20 // KiB, 1 GiB
	maxIterations = 100
)

// Hash hashes password with DefaultParams.
func Hash(password string) (string, error) {
	return HashWithParams(DefaultParams, password)
}

// HashWithParams hashes password with p and a fresh random salt.
func HashWithParams(p Params, password string) (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}

	salt := make([]byte, p.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: read salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports whether password matches encoded. A non-nil error means encoded
// could not be used at all, which differs from a plain mismatch.
func Verify(encoded, password string) (bool, error) {
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, err
	}
	other := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, p.KeyLength)
	return subtle.ConstantTimeCompare(key, other) == 1, nil
}

// NeedsRehash reports whether encoded was made with parameters other than p, or
// cannot be parsed. Call it after a successful Verify to upgrade stored hashes.
func NeedsRehash(encoded string, p Params) bool {
	got, _, _, err := decode(encoded)
	return err != nil || got != p
}

// validate rejects parameters argon2.IDKey would panic on or that decode would
// refuse to read back. An empty salt is refused because it makes every hash of
// the same password identical.
func (p Params) validate() error {
	if p.SaltLength == 0 || p.Memory == 0 || p.Memory > maxMemory || p.Iterations == 0 || p.Iterations > maxIterations ||
		p.Parallelism == 0 || p.KeyLength == 0 {
		return fmt.Errorf("password: parameters out of range: %+v", p)
	}
	return nil
}

func decode(encoded string) (p Params, salt, key []byte, err error) {
	// The base64 decoder silently skips CR and LF, even in Strict mode.
	if strings.ContainsAny(encoded, "\r\n") {
		return Params{}, nil, nil, ErrInvalidHash
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return Params{}, nil, nil, ErrInvalidHash
	}

	versionField, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return Params{}, nil, nil, ErrInvalidHash
	}
	version, err := strconv.ParseUint(versionField, 10, 32)
	if err != nil || strconv.FormatUint(version, 10) != versionField {
		return Params{}, nil, nil, ErrInvalidHash
	}
	if version != argon2.Version {
		return Params{}, nil, nil, ErrIncompatibleVersion
	}

	// Re-encoding and comparing rejects what Sscanf would let through: trailing
	// junk, signs, leading zeros and whitespace.
	var m, t, par uint64
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &par); err != nil ||
		fmt.Sprintf("m=%d,t=%d,p=%d", m, t, par) != parts[3] || m > maxMemory || t > maxIterations || par > math.MaxUint8 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	p.Memory, p.Iterations, p.Parallelism = uint32(m), uint32(t), uint8(par)

	enc := base64.RawStdEncoding.Strict()
	if salt, err = enc.DecodeString(parts[4]); err != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}
	if key, err = enc.DecodeString(parts[5]); err != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}
	p.SaltLength, p.KeyLength = uint32(len(salt)), uint32(len(key))

	if p.validate() != nil {
		return Params{}, nil, nil, ErrInvalidHash
	}
	return p, salt, key, nil
}
