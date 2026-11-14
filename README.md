# password

Argon2id password hashing in PHC string format (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`), byte-compatible with hashes written by `github.com/4Sigma/rum/crypto/phc`.

```go
enc, err := password.Hash("hunter2")

ok, err := password.Verify(enc, "hunter2") // err != nil: stored hash unusable; ok == false: mismatch

if ok && password.NeedsRehash(enc, password.DefaultParams) {
	// store a fresh password.Hash(plaintext)
}
```

`Verify` bounds the parameters it reads from the hash (memory, iterations, parallelism) so a tampered row cannot force unbounded work.
