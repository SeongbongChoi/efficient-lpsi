# DKL+23 laconic PSI baseline

The authors' implementation provides laconic encryption only. We implemented the PSI layer following Section 9 of DKL+23.

- Paper: N. Döttling, D. Kolonelos, R. W. F. Lai, C. Lin, G. Malavolta, A. Rahimi. Efficient Laconic Cryptography from Learning with Errors. EUROCRYPT 2023.
- Upstream: https://github.com/ahmadrezarahimi/laconic-encryption (MIT License, Copyright (c) 2022 Ahmadreza Rahimi)
- Pinned commit: `3c82d0e52ad7895094f60fab3bb47b12fcd8d527`

This folder does not contain upstream code. `fetch.sh` clones it, and `run.sh` adds our files on top.

## Files

| File | Description |
|---|---|
| `psi/psi.go` | PSI layer: receiver Round 1 (`Receiver.Round1`), sender encryption (`Encrypt`), receiver Round 2 (`Receiver.Round2`) |
| `cmd/psibench/main.go` | Single-threaded benchmark with n = m |
| `patches/LE_upd.patch` | Restores the `WaitGroup` calls that are commented out in upstream `LE/LE_upd.go`, so that `Enc`, `EncWithRandomness` and `WitGen` wait for their goroutines |
| `fetch.sh` | Clones upstream into `./upstream` at the pinned commit |
| `run.sh` | Runs `fetch.sh`, copies our files, applies the patch, builds, and runs the benchmark |

## Build and run

Requirements: Go 1.19 or later (tested with Go 1.25), a C compiler (for `go-sqlite3`), and git.

    ./run.sh -logn 2,4,6 -trials 3

The binary is left in `./psibench`. To pin it to one core:

    GOMAXPROCS=1 taskset -c 2 ./psibench -logn 2,4,6 -trials 3

| Option | Default | Description |
|---|---|---|
| `-logn` | `2,4,6` | log2 of n = m, comma separated |
| `-trials` | `3` | Runs per size |
| `-d` | `256` | Ring degree |
| `-db` | system temp directory | Directory for the SQLite databases of the tree, removed after each run |

## Output

One CSV line per run:

    CSV,logn,trial,n,m,setup_s,kgen_s,upd_s,wgen_s,r1_s,s_s,r2_s,enc_unit_s,dec_unit_s,digest_B,digest_packed_B,msg_B,msg_packed_B,ctxt_B,ctxt_packed_B,ctxt_polys,inter,expected

- `r1_s` = `kgen_s + upd_s + wgen_s`, the receiver's Round 1
- `s_s`: the sender's time for n ciphertexts
- `r2_s`: the receiver's time to decrypt the n ciphertexts with each of the m keys
- `enc_unit_s` = `s_s / n`, `dec_unit_s` = `r2_s / (n m)`
- `*_B`: sizes from lattigo `MarshalBinary`
- `*_packed_B`: sizes with coefficients packed to `log q` bits
- `inter`: the intersection size found, `expected` = n/2
