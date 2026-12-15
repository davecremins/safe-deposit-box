# Safe Deposit Box [![pipeline status](https://gitlab.com/davecremins/safe-deposit-box/badges/master/pipeline.svg)](https://gitlab.com/davecremins/safe-deposit-box/commits/master)[![coverage report](https://gitlab.com/davecremins/safe-deposit-box/badges/master/coverage.svg)](https://gitlab.com/davecremins/safe-deposit-box/commits/master)[![Go Report Card](https://goreportcard.com/badge/gitlab.com/davecremins/safe-deposit-box)](https://goreportcard.com/report/gitlab.com/davecremins/safe-deposit-box)

## Description
Safe deposit box (SDB) is a tool that secures data. Security of data is provided through the use of industry standard encryption algorithms and schemes. 
SDB can be used to: 
- Secure keys, creds, secrets, etc. 
- Encrypt data before it is persisted 
- Generate on the fly keys that will have specific lease periods
- Encrypt data without storing it

## Installation
Requires Go 1.22 or newer.

```sh
go install gitlab.com/davecremins/safe-deposit-box@latest   # or: go build -o sdb .
```

## Usage
`sdb` has two commands, `encrypt` and `decrypt`. They also answer to the short
names `enc`/`e` and `dec`/`d`. Each takes optional flags and at most one input file:

```sh
sdb encrypt [flags] [FILE]
sdb decrypt [flags] [FILE]
```

`go install` names the binary `safe-deposit-box`. Build it as `sdb` with
`go build -o sdb .`, or add `alias sdb=safe-deposit-box` to your shell profile.

The passphrase is read from the terminal, even when data is piped in. `encrypt`
asks for it twice to catch typos; `decrypt` asks once.

### Encrypt
```sh
sdb encrypt notes.md                  # writes notes.md.sdb
sdb encrypt -o vault.sdb notes.md     # choose the output path
sdb encrypt -f notes.md               # overwrite an existing notes.md.sdb
sdb encrypt -o - notes.md > notes.sdb # write to stdout
sdb e notes.md                        # short name
```

### Decrypt
```sh
sdb decrypt notes.md.sdb              # writes notes.md
sdb decrypt -o copy.md notes.md.sdb   # choose the output path
sdb decrypt -f notes.md.sdb           # overwrite an existing notes.md
sdb decrypt -o - notes.md.sdb         # print to the terminal
sdb decrypt -o backup.tar backup.bin  # input without .sdb needs -o
sdb d notes.md.sdb                    # short name
```

### Pipes and streams
With no input file, or `-` as the file, data is read from stdin and written to stdout.
```sh
echo "my secret" | sdb encrypt > secret.sdb
echo "my secret" | sdb encrypt -o secret.sdb
sdb encrypt < notes.md > notes.md.sdb
tar cz docs | sdb encrypt > docs.tgz.sdb

sdb decrypt < secret.sdb
cat secret.sdb | sdb decrypt -
sdb decrypt -o docs.tgz - < docs.tgz.sdb
sdb decrypt -o - docs.tgz.sdb | tar xz
```

### Scripts
`-passphrase-file` reads the passphrase from the first line of a file, so no
terminal is needed. Keep that file private (`chmod 600`).
```sh
sdb encrypt -passphrase-file pw.txt backup.tar
pg_dump mydb | sdb encrypt -passphrase-file pw.txt > mydb.sql.sdb
sdb decrypt -passphrase-file pw.txt -o - mydb.sql.sdb | psql mydb
```

### Help
```sh
sdb help          # list the commands
sdb encrypt -h    # list the flags of a command
```

### Flags
| Flag | Meaning |
|------|---------|
| `-o PATH` | output path (`-` for stdout) |
| `-f` | overwrite an existing output file |
| `-passphrase-file PATH` | read the passphrase from the first line of a file instead of the terminal |

Rules worth knowing:
- Flags must come before the file name: `sdb decrypt -o - FILE`, not `sdb decrypt FILE -o -`.
- Default output: `encrypt FILE` writes `FILE.sdb`; `decrypt FILE.sdb` writes `FILE`;
  stdin input goes to stdout.
- An existing output file is never replaced unless `-f` is given, and the input
  can never be its own output.
- `encrypt` refuses to write encrypted data to a terminal; redirect stdout or use `-o`.
- Exit codes: `0` success, `1` the operation failed (wrong passphrase, I/O error,
  existing output), `2` invalid command line.

The original file is left in place after encryption. Deleting it securely is up to you,
because overwriting files in place is unreliable on SSDs and journaling or copy-on-write
filesystems.

## How it works
See [docs/architecture.md](docs/architecture.md) for diagrams and [docs/argon2id.md](docs/argon2id.md) for background on key derivation.

SDB uses *envelope encryption*, like a bank vault: your passphrase opens the box,
and the box holds the key that locks your data.

1. A fresh random 256-bit **data key** is generated for every file.
2. The data is encrypted with **ChaCha20-Poly1305** in 64 KiB authenticated chunks
   (the STREAM construction). Memory use stays flat for any file size, and modified,
   reordered or truncated data is rejected.
3. The data key is encrypted ("wrapped") with **XChaCha20-Poly1305**. The wrapping key
   is derived from your passphrase with **Argon2id** (t=3, m=64 MiB, p=4, per RFC 9106)
   and a random salt.
4. Only the wrapped key is stored in the file header, and the whole header is
   authenticated. Neither the passphrase nor any usable key is ever written to disk,
   and keys are wiped from memory after use.

When the output is a file, it is first written to a temporary file with `0600`
permissions and renamed into place only after every chunk has been verified.
When decrypting to stdout, data is streamed as it is verified. If decryption
fails partway, any output already written must be discarded.

### File format (v1)
| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 3 | magic `SDB` |
| 3 | 1 | version `1` |
| 4 | 1 | KDF id (`1` = Argon2id) |
| 5 | 4 | Argon2id time cost (big-endian) |
| 9 | 4 | Argon2id memory, KiB (big-endian) |
| 13 | 1 | Argon2id threads |
| 14 | 16 | salt |
| 30 | 24 | key-wrap nonce |
| 54 | 48 | wrapped data key + tag |
| 102 | … | payload chunks, each up to 64 KiB of ciphertext plus a 16-byte tag |

Chunk nonces are an 88-bit big-endian counter followed by a flag byte, which is `1`
only on the final chunk.

## Development
```sh
make test          # run tests with the race detector and print coverage
make cover-check   # fail if total coverage is below 80%
make bench         # encryption throughput benchmark
```
