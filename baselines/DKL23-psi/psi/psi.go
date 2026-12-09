// Package psi is the laconic PSI of DKL+23, Section 9, on top of package LE.
package psi

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"strconv"
	"time"

	"github.com/tuneinsight/lattigo/v3/ring"
	"lattice-LE-go/LE"
	"lattice-LE-go/matrix"
)

// Hash maps an element to an index of the tree (Layers = 50 bits).
func Hash(le *LE.LE, x uint64) uint64 {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], x)
	h := sha256.Sum256(append([]byte("DKL23-PSI-H"), buf[:]...))
	return binary.BigEndian.Uint64(h[:8]) & (uint64(1)<<le.Layers - 1)
}

// NewTree creates the aux database tables used by LE.Upd / LE.WitGen.
func NewTree(db *sql.DB, le *LE.LE) error {
	for i := 0; i <= le.Layers; i++ {
		q := "CREATE TABLE tree_" + strconv.Itoa(i) + " (p1 BLOB, p2 BLOB, P3 BLOB, p4 BLOB, y_def BOOLEAN)"
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

type Ciphertext struct {
	C0, C1 []*matrix.Vector
	C      *matrix.Vector
	D      *ring.Poly
}

type Receiver struct {
	LE  *LE.LE
	DB  *sql.DB
	X   []uint64
	sk  []*matrix.Vector
	wl  [][]*matrix.Vector
	wr  [][]*matrix.Vector
	Msg *ring.Poly

	// st (root of the tree, NTT form) sent to the sender with Msg
	Digest *matrix.Vector
}

type R1Times struct{ KGen, Upd, WGen time.Duration }

// Round1 is PSI.R1: KGen and Upd at H(x_i) for every element, then WGen on
// the final tree (a witness generated before later updates would be stale),
// and a random msg.
func (r *Receiver) Round1() R1Times {
	var t R1Times
	m := len(r.X)
	r.sk = make([]*matrix.Vector, m)
	r.wl = make([][]*matrix.Vector, m)
	r.wr = make([][]*matrix.Vector, m)
	for i, x := range r.X {
		t0 := time.Now()
		pk, sk := r.LE.KeyGen()
		t1 := time.Now()
		LE.Upd(r.DB, Hash(r.LE, x), r.LE.Layers, pk, r.LE)
		t2 := time.Now()
		r.sk[i] = sk
		t.KGen += t1.Sub(t0)
		t.Upd += t2.Sub(t1)
	}
	for i, x := range r.X {
		t0 := time.Now()
		r.wl[i], r.wr[i] = LE.WitGen(r.DB, r.LE, Hash(r.LE, x))
		t.WGen += time.Since(t0)
	}
	r.Digest = LE.ReadFromDB(r.DB, 0, 0, r.LE).NTT(r.LE.R)
	r.Msg = matrix.NewRandomPolyBinary(r.LE.R)
	return t
}

// Round2 is PSI.R2 for one ciphertext: Dec with every (sk_k, wit_k) and
// return the indices k with Dec = msg.
func (r *Receiver) Round2(ct *Ciphertext) []int {
	var hits []int
	for k := range r.X {
		m := LE.Dec(r.LE, r.sk[k], r.wl[k], r.wr[k], ct.C0, ct.C1, ct.C, ct.D)
		if decodeEquals(r.LE, m, r.Msg) {
			hits = append(hits, k)
		}
	}
	return hits
}

func decodeEquals(le *LE.LE, p, msg *ring.Poly) bool {
	q14, q34 := le.Q/4, (le.Q/4)*3
	for i := 0; i < le.R.N; i++ {
		var bit uint64 = 1
		if c := p.Coeffs[0][i]; c < q14 || c > q34 {
			bit = 0
		}
		if bit != msg.Coeffs[0][i] {
			return false
		}
	}
	return true
}

// Encrypt is one ciphertext of PSI.S: Enc(pp, st, H(y), msg) with fresh
// randomness (sampled as in main.go).
func Encrypt(le *LE.LE, digest *matrix.Vector, msg *ring.Poly, y uint64) *Ciphertext {
	r := make([]*matrix.Vector, le.Layers+1)
	e0 := make([]*matrix.Vector, le.Layers+1)
	e1 := make([]*matrix.Vector, le.Layers+1)
	for j := 0; j <= le.Layers; j++ {
		r[j] = matrix.NewRandomVec(le.N, le.R, le.PRNG).NTT(le.R)
		if j == le.Layers {
			e0[j] = matrix.NewNoiseVec(le.M2, le.R, le.PRNG, le.Sigma, le.Bound).NTT(le.R)
		} else {
			e0[j] = matrix.NewNoiseVec(le.M, le.R, le.PRNG, le.Sigma, le.Bound).NTT(le.R)
		}
		e1[j] = matrix.NewNoiseVec(le.M, le.R, le.PRNG, le.Sigma, le.Bound).NTT(le.R)
	}
	e := le.SamplerGaussian.ReadNew()
	c0, c1, c, d := LE.Enc(le, digest, Hash(le, y), msg, r, e0, e1, e)
	return &Ciphertext{c0, c1, c, d}
}

// Size in bytes: lattigo MarshalBinary, and coefficients packed to qBits bits.
func PolysSize(le *LE.LE, ps []*ring.Poly) (marshal, packed int) {
	for _, p := range ps {
		b, _ := p.MarshalBinary()
		marshal += len(b)
	}
	packed = (len(ps)*le.R.N*le.QBits + 7) / 8
	return
}

func (ct *Ciphertext) Polys() []*ring.Poly {
	var ps []*ring.Poly
	for _, v := range ct.C0 {
		ps = append(ps, v.Elements...)
	}
	for _, v := range ct.C1 {
		ps = append(ps, v.Elements...)
	}
	ps = append(ps, ct.C.Elements...)
	return append(ps, ct.D)
}
