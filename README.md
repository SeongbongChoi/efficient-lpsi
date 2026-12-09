# Efficient Laconic PSI

This repository contains the implementation of the paper
*"Pairing-Based Laconic Private Set Intersection with Linear-Time Intersection Retrieval"*.

| Protocol | Description | Source |
|---|---|---|
| ELPsi | Our semi-honest protocol | `volePSI/ELPsi.h`, `volePSI/ELPsi.cpp` |
| MELPsi | Our maliciously secure protocol | `volePSI/MELPsi.h`, `volePSI/MELPsi.cpp` |
| LPsi | Baseline: the semi-honest protocol of ALOS22 (Aranha, Lin, Orlandi, Simkin, *"Laconic Private Set-Intersection From Pairings"*, ACM CCS 2022) | `volePSI/LPsi.h`, `volePSI/LPsi.cpp` |

LPsi is ported to C++ from the authors' C implementation in RELIC, and the receiver's first round and key setup of our protocols are adapted from the same code (Apache License 2.0, see `LICENSE.RELIC`).

The baseline for the LWE-based protocol of DKL+23 is in [`baselines/DKL23-psi/`](baselines/DKL23-psi/README.md).

## Build

Tested on Ubuntu 20.04.6 LTS.

```
sudo apt install build-essential cmake git python3 libgmp-dev libboost-dev
git clone https://github.com/SeongbongChoi/efficient-lpsi.git
cd efficient-lpsi
./build.sh
python3 build.py
cd out/build/linux/frontend
```

`build.sh` fetches RELIC 0.7.0 (commit `9fc7356e3c304ec3b0f2f5c34c8ff4a12bac3783`) and builds it with the following options.

```
-DCMAKE_BUILD_TYPE=Release -DARCH=X64 -DWSIZE=64 -DRAND=UDEV -DSHLIB=off
-DSTLIB=on -DSTBIN=off -DTIMER=HREAL -DCHECK=off -DVERBS=off -DARITH=x64-asm-6l
-DFP_PRIME=381 -DFP_PMERS=off -DFP_QNRES=on -DBN_PRECI=3072 -DMULTI=PTHREAD
-DCURVE=B12-381 -DFP_METHD="INTEG;INTEG;INTEG;MONTY;LOWER;LOWER;SLIDE"
-DFPX_METHD="INTEG;INTEG;LAZYR" -DEP_METHD="PROJC;JACOB;LWNAF;COMBS;INTER"
-DEP2_METHD="PROJC;JACOB;LWNAF;COMBS;INTER" -DPP_METHD="LAZYR;OATEP"
-DWITH_BN=on -DWITH_DV=on -DWITH_FP=on -DWITH_FPX=on -DWITH_EP=on -DWITH_EPX=on
-DWITH_EP2=on -DWITH_PP=on -DWITH_PC=on -DWITH_MD=on -DWITH_FB=on
```

## Tests

```
./frontend -u -list      # list tests
./frontend -u            # run all tests
./frontend -u 3          # run test 3
./frontend -u 15 16 17   # run tests 15, 16, and 17
```

| Index | Test | Index | Test |
|---|---|---|---|
| 0-3 | ELPsi: empty, partial, full, perf | 11-14 | MELPsi: empty, partial, full, abort |
| 4-7 | LPsi: empty, partial, full, perf | 15-17 | Trapdoor: sh, mal, alos |
| 8-10 | Benchmark: okvs, poly, group | 18 | MELPsi: perf |

## Benchmarks

The perf tests are ELPsi (3), MELPsi (18), and LPsi (7).

```
./frontend -u 3 -nn 8 -mm 8
```

| Option | Description |
|---|---|
| `-nn`, `-mm` | log2 of the sender's and the receiver's set sizes (or `-n`, `-m` for the sizes) |
| `-port <p>` | run over TCP on `localhost:<p>` (default 1212: `AsioSocket::makePair`) |
| `-trapdoor` | benchmark only: the receiver computes the first round with the setup trapdoor `s`. It gives the same first round (checked by tests 15-17) much faster, so it is for measuring the sender and the retrieval, not the first round |
| `-senders-k <k>` | one first round, then `k` senders with fresh random sets. `-yseed` sets the receiver's set (default: 1) |

The output includes the sender's and the receiver's timers, with one time point per protocol step.

Micro-benchmarks of OKVS, polynomial, and group operations. Without `-okvs`, `-poly`, or `-group`, all three run. `-nn` selects one size 2^nn (default: 20 for OKVS, 12 for polynomial and group), and `-trials` the number of trials (default: 10).

```
./frontend -micro [-okvs | -poly | -group] [-nn 14] [-trials 5]
```
