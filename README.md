# password

Argon2id password hashing and verification, stored as self-describing PHC strings. Use it for storing user passwords. Don't use it for API keys or other high-entropy secrets (a fast hash is enough there and Argon2 only adds latency) or for encryption.

The encoding is byte-compatible with hashes written by `github.com/4Sigma/rum/crypto/phc`, so existing rows verify unchanged.

## Install

```sh
go get github.com/rum-go-framework/password
```

## Usage

A login function that verifies the password, hides whether the account exists, and upgrades old hashes:

```go
import (
	"errors"

	"github.com/rum-go-framework/password"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

// dummyHash makes unknown accounts cost one Argon2 run, like known ones.
var dummyHash = mustHash("not-a-real-password")

func mustHash(plain string) string {
	h, err := password.Hash(plain)
	if err != nil {
		panic(err)
	}
	return h
}

type User struct {
	ID           int64
	PasswordHash string
}

type Store interface {
	// UserByEmail returns nil, nil when not found.
	UserByEmail(email string) (*User, error)
	SetPasswordHash(id int64, hash string) error
}

func Login(s Store, email, plain string) (*User, error) {
	u, err := s.UserByEmail(email)
	if err != nil {
		return nil, err
	}
	stored := dummyHash
	if u != nil {
		stored = u.PasswordHash
	}

	ok, err := password.Verify(stored, plain)
	if err != nil {
		// Unusable stored hash: a server-side problem, not a bad guess.
		return nil, err
	}
	if !ok || u == nil {
		return nil, ErrInvalidCredentials
	}

	if password.NeedsRehash(u.PasswordHash, password.DefaultParams) {
		// Best effort: the login already succeeded.
		if h, err := password.Hash(plain); err == nil {
			_ = s.SetPasswordHash(u.ID, h)
		}
	}
	return u, nil
}
```

## Algorithm and hash format

Argon2id (`golang.org/x/crypto/argon2`), random salt from `crypto/rand`, encoded as:

```text
$argon2id$v=19$m=<KiB>,t=<iterations>,p=<lanes>$<salt>$<hash>
```

Salt and hash are standard base64 without padding. Decoding is strict: trailing characters, leading zeros, extra `$` segments and an empty salt make the hash invalid (`ErrInvalidHash`). Every hash carries its own parameters, so each row can be verified with the cost it was created with.

`DefaultParams` (used by `Hash`):

| Field | Value |
| --- | --- |
| `Memory` | `64 * 1024` KiB (64 MiB) |
| `Iterations` | `3` |
| `Parallelism` | `2` |
| `SaltLength` | `16` bytes |
| `KeyLength` | `32` bytes |

Each hash or verification allocates `Memory` KiB and takes tens of milliseconds. Budget for it on login endpoints (rate limit them).

## API

### Hash

```go
func Hash(password string) (string, error)
```

Hashes with `DefaultParams`.

### HashWithParams

```go
func HashWithParams(p Params, password string) (string, error)
```

Hashes with custom `Params` and a fresh salt. It returns an error for out-of-range parameters or a zero `SaltLength`. An empty salt is also rejected when decoding.

### Verify

```go
func Verify(encoded, password string) (bool, error)
```

Compares in constant time. `(false, nil)` is a wrong password. A non-nil error means `encoded` is unusable, which is a different condition.

### NeedsRehash

```go
func NeedsRehash(encoded string, p Params) bool
```

Reports `true` if `encoded` was made with any parameter different from `p` (including salt or key length), or cannot be parsed.

### Params

Fields: `Memory` (KiB), `Iterations`, `Parallelism` (`uint8`), `SaltLength`, `KeyLength`.

These bounds are enforced when decoding and by `HashWithParams`:

- `Memory`: 1 to 1 GiB (`1 << 20` KiB).
- `Iterations`: 1 to 100.
- `Parallelism`: 1 to 255.
- `KeyLength`: at least 1.

`Verify` runs with the parameters stored in the hash, so these limits stop a tampered row from forcing a huge allocation or run time.

### Rehash on login

`NeedsRehash` is how you raise the cost over time: change the `Params` you compare against, and every user is upgraded the next time they log in with the right password.

Only the plaintext can produce the new hash, so call it right after a successful `Verify` (as in the example). A hash that `NeedsRehash` flags as unparsable never reaches that point, because `Verify` already failed with an error.

If you use custom parameters for hashing, pass the same value to `HashWithParams` and `NeedsRehash`, or every login will trigger a rehash.

## Errors

Check these with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrInvalidHash` | Not an `argon2id` PHC string, bad encoding, or parameters out of bounds. |
| `ErrIncompatibleVersion` | Argon2 version other than `v=19`. |

## Concurrency

All functions are stateless and safe for concurrent use. `DefaultParams` is a plain package variable: set it at most once at startup, before any goroutine uses it.

## Anti-patterns

### Comparing hashes yourself

Hashing again and using `==` leaks timing and ignores the salt and stored parameters.

```go
// Wrong: different salt every time, never equal; and not constant time.
h, _ := password.Hash(plain)
if h == stored { /* ... */ }

// Right
ok, err := password.Verify(stored, plain)
```

### Treating a Verify error as a wrong password

`ok == false` with a nil error is a bad guess. A non-nil error means the stored value is corrupt, truncated or not an Argon2id hash (for example a legacy bcrypt row).

Log it server-side and fail the request without telling the caller why. Never ignore it.

### Leaking whether an account exists

Returning early when the user is not found makes unknown accounts answer much faster than known ones, and a different error message does the same job.

Verify against a dummy hash and return one generic error, as in the usage example. Create `dummyHash` with the same `Params` as real hashes.

### Pre-truncating or pre-processing the password

Argon2id has no 72-byte limit like bcrypt, so passwords are hashed in full. Don't trim, truncate or lower-case them.

Instead cap the length at your API boundary (for example 1 KiB) so an attacker cannot make you process megabytes per request.

### Storing or logging plaintext passwords

Never log plaintext passwords or the encoded hash. A leaked hash allows offline guessing.

### Using weak parameters in production to keep tests fast

Use `HashWithParams` with small values only in tests, and keep production on `DefaultParams` or stronger.

### Hashing API tokens with Hash

Argon2 cost makes every request slow for no gain on random secrets. Use a plain digest.

## Testing

Production parameters cost 64 MiB and tens of milliseconds per call. In tests, use small parameters to stay fast:

```go
var fast = password.Params{
	Memory:      8,
	Iterations:  1,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

enc, err := password.HashWithParams(fast, "pw")
```

`Verify` works with any hash regardless of the parameters it was made with, so `fast` hashes verify like production ones. `NeedsRehash(enc, password.DefaultParams)` reports `true` for them.
