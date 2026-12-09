// psibench measures the laconic PSI of package psi.
//
//	GOMAXPROCS=1 taskset -c 2 go run ./cmd/psibench -logn 2,4,6 -trials 3 -db /tmp/psi
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"lattice-LE-go/LE"
	"lattice-LE-go/psi"
)

func sec(d time.Duration) float64 { return d.Seconds() }

func main() {
	logns := flag.String("logn", "2,4,6", "log2 of n = m, comma separated")
	trials := flag.Int("trials", 3, "runs per size")
	d := flag.Int("d", 256, "ring degree")
	dir := flag.String("db", os.TempDir(), "directory for the aux databases")
	flag.Parse()
	runtime.GOMAXPROCS(1)

	fmt.Println("CSV,logn,trial,n,m,setup_s,kgen_s,upd_s,wgen_s,r1_s,s_s,r2_s,enc_unit_s,dec_unit_s," +
		"digest_B,digest_packed_B,msg_B,msg_packed_B,ctxt_B,ctxt_packed_B,ctxt_polys,inter,expected")
	for _, s := range strings.Split(*logns, ",") {
		logn, _ := strconv.Atoi(s)
		n := 1 << logn
		for t := 0; t < *trials; t++ {
			run(logn, t, n, n, *d, *dir)
		}
	}
}

func run(logn, trial, n, m, d int, dir string) {
	t0 := time.Now()
	le := LE.Setup(180143985094819841, 58, d, 4)
	setup := time.Since(t0)

	path := filepath.Join(dir, fmt.Sprintf("psi_n%d_t%d.db", n, trial))
	os.Remove(path)
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		panic(err)
	}
	defer func() { db.Close(); os.Remove(path) }()
	if err := psi.NewTree(db, le); err != nil {
		panic(err)
	}

	rng := rand.New(rand.NewSource(int64(1000*logn + trial)))
	X := make([]uint64, m)
	for i := range X {
		X[i] = rng.Uint64()
	}
	Y := make([]uint64, n)
	for j := range Y {
		if j < n/2 {
			Y[j] = X[j]
		} else {
			Y[j] = rng.Uint64()
		}
	}

	R := &psi.Receiver{LE: le, DB: db, X: X}
	t1 := R.Round1()
	r1 := t1.KGen + t1.Upd + t1.WGen

	digestB, digestP := psi.PolysSize(le, R.Digest.Elements)

	// PSI.S and PSI.R2, one ciphertext at a time in the order pi
	var tS, tR2 time.Duration
	var ctxtB, ctxtP, ctxtPolys int
	found := map[int]bool{}
	for _, j := range rng.Perm(n) {
		a := time.Now()
		ct := psi.Encrypt(le, R.Digest, R.Msg, Y[j])
		b := time.Now()
		if ctxtPolys == 0 {
			ps := ct.Polys()
			ctxtPolys = len(ps)
			ctxtB, ctxtP = psi.PolysSize(le, ps)
		}
		c := time.Now()
		for _, k := range R.Round2(ct) {
			found[k] = true
		}
		tS += b.Sub(a)
		tR2 += time.Since(c)
	}

	inter := 0
	for k := range found {
		if k >= n/2 {
			panic(fmt.Sprintf("false positive x_%d", k))
		}
		inter++
	}

	msgMarshal, _ := R.Msg.MarshalBinary()
	fmt.Printf("CSV,%d,%d,%d,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",
		logn, trial, n, m, sec(setup), sec(t1.KGen), sec(t1.Upd), sec(t1.WGen), sec(r1), sec(tS), sec(tR2),
		sec(tS)/float64(n), sec(tR2)/float64(n*m),
		digestB, digestP, len(msgMarshal), le.R.N/8, ctxtB, ctxtP, ctxtPolys, inter, n/2)
}
