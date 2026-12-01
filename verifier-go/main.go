// SHA Arena verifier — second, independent implementation, in Go.
//
// Written directly from FIPS 180-4 (SHA-256) plus the SHA Arena reduced-round
// convention used by the Python verifier: standard padding, standard initial
// hash value, and the compression function run for only the first R of its
// 64 steps on every block, with the usual feed-forward addition. At R=64 this
// is exactly SHA-256.
//
// Usage:
//
//	verify-go submission.json   -> VERIFIED / REJECTED + reason
//	verify-go --digest R hexmsg -> hex digest of the R-round hash of hexmsg
//	verify-go --compress S FF ivhex blockhex
//	                            -> hex output of the S-step compression
//	                               function on one 64-byte block, chaining
//	                               value ivhex, feed-forward FF (true/false)
//	verify-go --selftest        -> NIST SHA-256 test vectors check
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"os"
	"strconv"
	"strings"
)

// Round constants: first 32 bits of the fractional parts of the cube roots
// of the first 64 primes (FIPS 180-4 §4.2.2).
var roundK [64]uint32 = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

// Initial hash value: first 32 bits of the fractional parts of the square
// roots of the first 8 primes (FIPS 180-4 §5.3.3).
var initialState [8]uint32 = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

func rotr(x uint32, n uint) uint32 { return bits.RotateLeft32(x, -int(n)) }

// pad applies SHA-256 padding (FIPS 180-4 §5.1.1): append 1 bit, then zeros,
// then the message length as a 64-bit big-endian integer, to a multiple of
// 512 bits.
func pad(msg []byte) []byte {
	bitLen := uint64(len(msg)) * 8
	out := make([]byte, 0, len(msg)+72)
	out = append(out, msg...)
	out = append(out, 0x80)
	for len(out)%64 != 56 {
		out = append(out, 0x00)
	}
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], bitLen)
	return append(out, lenBuf[:]...)
}

// blockDigest runs the message schedule and the first `rounds` compression
// steps on one 512-bit block, returning the state after feed-forward.
func blockDigest(state [8]uint32, block []byte, rounds int) [8]uint32 {
	// Message schedule (§6.2.2 step 1).
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[i*4:])
	}
	for t := 16; t < 64; t++ {
		x, y := w[t-15], w[t-2]
		s0 := rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)
		s1 := rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10)
		w[t] = w[t-16] + s0 + w[t-7] + s1
	}
	// Working variables (§6.2.2 step 2-3), kept in an array v[0..7] = a..h.
	v := state
	for t := 0; t < rounds; t++ {
		bigS1 := rotr(v[4], 6) ^ rotr(v[4], 11) ^ rotr(v[4], 25)
		choose := (v[4] & v[5]) ^ (^v[4] & v[6])
		temp1 := v[7] + bigS1 + choose + roundK[t] + w[t]
		bigS0 := rotr(v[0], 2) ^ rotr(v[0], 13) ^ rotr(v[0], 22)
		majority := (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2])
		temp2 := bigS0 + majority
		// Rotate the working variables: after this copy v[1]=old a (new b),
		// v[2]=old b (new c), v[3]=old c (new d), v[4]=old d, v[5]=old e
		// (new f), v[6]=old f (new g), v[7]=old g (new h).
		copy(v[1:], v[:7])
		v[4] += temp1 // new e = old d + temp1
		v[0] = temp1 + temp2
	}
	// Feed-forward (§6.2.2 step 4).
	var next [8]uint32
	for i := range state {
		next[i] = state[i] + v[i]
	}
	return next
}

// Digest computes the reduced-round SHA-256 of msg. rounds==64 is plain
// SHA-256 and is computed through the same code path (no library shortcut),
// so the fuzz comparison exercises this implementation end to end.
func Digest(msg []byte, rounds int) [32]byte {
	state := initialState
	padded := pad(msg)
	for off := 0; off < len(padded); off += 64 {
		state = blockDigest(state, padded[off:off+64], rounds)
	}
	var out [32]byte
	for i, word := range state {
		binary.BigEndian.PutUint32(out[i*4:], word)
	}
	return out
}

// samePrefix reports whether digests a and b agree on their first n bits.
func samePrefix(a, b [32]byte, n int) bool {
	if n <= 0 {
		return false
	}
	if n >= 256 {
		return a == b
	}
	wholeBytes := n / 8
	for i := 0; i < wholeBytes; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	if rem := uint(n % 8); rem > 0 {
		mask := byte(0xff << (8 - rem))
		if a[wholeBytes]&mask != b[wholeBytes]&mask {
			return false
		}
	}
	return true
}

// compressionOutput runs the first `steps` compression steps on a single
// 64-byte block with the given incoming chaining value. With feed-forward
// on (the SHA-256 rule) the result is chaining + working variables; with
// it off the working variables alone are returned — i.e. the fed-forward
// sum with the incoming chaining value taken back off, word by word.
func compressionOutput(chain [8]uint32, block []byte, steps int, feedforward bool) [32]byte {
	after := blockDigest(chain, block, steps)
	var out [32]byte
	for i, word := range after {
		if !feedforward {
			word -= chain[i] // uint32 wrap is exactly the modular subtraction
		}
		binary.BigEndian.PutUint32(out[i*4:], word)
	}
	return out
}

// parseChain decodes a 32-byte hex chaining value (IV) into 8 words.
func parseChain(s string) ([8]uint32, error) {
	var chain [8]uint32
	raw, err := hex.DecodeString(s)
	if err != nil {
		return chain, err
	}
	if len(raw) != 32 {
		return chain, fmt.Errorf("IV/chaining value must be 32 bytes")
	}
	for i := range chain {
		chain[i] = binary.BigEndian.Uint32(raw[i*4:])
	}
	return chain, nil
}

func differingBits(a, b [32]byte) int {
	total := 0
	for i := range a {
		total += bits.OnesCount8(a[i] ^ b[i])
	}
	return total
}

type submission struct {
	Type          string  `json:"type"`
	Mode          *string `json:"mode"`
	Rounds        *int    `json:"rounds"`
	Steps         *int    `json:"steps"`
	IVMode        *string `json:"iv_mode"`
	TruncatedBits *int    `json:"truncated_bits"`
	Msg1Hex       *string `json:"msg1_hex"`
	Msg2Hex       *string `json:"msg2_hex"`
	MaxDiffBits   *int    `json:"max_diff_bits"`
	Feedforward   *bool   `json:"feedforward"`
	IVHex         *string `json:"iv_hex"`
	IV1Hex        *string `json:"iv1_hex"`
	IV2Hex        *string `json:"iv2_hex"`
	Block1Hex     *string `json:"block1_hex"`
	Block2Hex     *string `json:"block2_hex"`
}

func (sub *submission) resolveSteps() (int, error) {
	if sub.Rounds != nil && sub.Steps != nil && *sub.Rounds != *sub.Steps {
		return 0, fmt.Errorf("conflicting rounds (%d) and steps (%d)", *sub.Rounds, *sub.Steps)
	}
	if sub.Rounds != nil {
		return *sub.Rounds, nil
	}
	if sub.Steps != nil {
		return *sub.Steps, nil
	}
	return 64, nil
}

func (sub *submission) validateBounds() (*int, int, error) {
	if sub.Type == "collision" {
		if sub.MaxDiffBits != nil {
			return nil, 0, fmt.Errorf("max_diff_bits is only valid for near_collision")
		}
		if sub.TruncatedBits == nil {
			return nil, 0, nil
		}
		n := *sub.TruncatedBits
		if n < 1 || n > 255 {
			return nil, 0, fmt.Errorf("truncated_bits must be in 1..255")
		}
		return &n, 0, nil
	}
	if sub.TruncatedBits != nil {
		return nil, 0, fmt.Errorf("truncated_bits is not valid for near_collision")
	}
	if sub.MaxDiffBits == nil {
		return nil, 0, fmt.Errorf("near_collision requires max_diff_bits in 1..127")
	}
	limit := *sub.MaxDiffBits
	if limit < 1 || limit >= 128 {
		return nil, 0, fmt.Errorf("max_diff_bits out of range (need 1..127)")
	}
	return nil, limit, nil
}

func reject(format string, args ...any) int {
	fmt.Printf("REJECTED: "+format+"\n", args...)
	return 1
}

// verifyCompression decides a single-block compression-function claim:
// semi-free-start (one shared non-standard chaining value) or free-start
// (distinct chaining values per block), at `steps` steps with feed-forward.
func verifyCompression(sub *submission, steps int, trunc *int, limit int) int {
	ivMode := ""
	if sub.IVMode != nil {
		ivMode = *sub.IVMode
	}
	if ivMode != "semi_free_start" && ivMode != "free_start" {
		return reject("compression mode requires iv_mode semi_free_start or free_start")
	}
	if sub.Feedforward != nil && !*sub.Feedforward {
		return reject("compression claims require feedforward=true (see DEFINITIONS.md)")
	}
	if sub.Block1Hex == nil || sub.Block2Hex == nil {
		return reject("bad compression submission: missing block1_hex or block2_hex")
	}
	block1, err1 := hex.DecodeString(*sub.Block1Hex)
	block2, err2 := hex.DecodeString(*sub.Block2Hex)
	if err1 != nil || err2 != nil {
		return reject("bad compression submission: %v / %v", err1, err2)
	}
	if len(block1) != 64 || len(block2) != 64 {
		return reject("bad compression submission: blocks must be exactly 64 bytes")
	}
	var chain1, chain2 [8]uint32
	var err error
	if ivMode == "semi_free_start" {
		if sub.IVHex == nil {
			return reject("bad compression submission: missing iv_hex")
		}
		if chain1, err = parseChain(*sub.IVHex); err != nil {
			return reject("bad compression submission: %v", err)
		}
		chain2 = chain1
		if chain1 == initialState {
			return reject("semi_free_start requires chaining value different from standard SHA-256 IV")
		}
	} else {
		if sub.IV1Hex == nil || sub.IV2Hex == nil {
			return reject("bad compression submission: missing iv1_hex or iv2_hex")
		}
		if chain1, err = parseChain(*sub.IV1Hex); err != nil {
			return reject("bad compression submission: %v", err)
		}
		if chain2, err = parseChain(*sub.IV2Hex); err != nil {
			return reject("bad compression submission: %v", err)
		}
		if chain1 == chain2 {
			return reject("free_start requires distinct chaining values (iv1 != iv2); use semi_free_start for shared IV")
		}
	}
	if string(block1) == string(block2) && chain1 == chain2 {
		return reject("identical block and chaining value — not a collision")
	}
	d1 := compressionOutput(chain1, block1, steps, true)
	d2 := compressionOutput(chain2, block2, steps, true)
	h1, h2 := hex.EncodeToString(d1[:]), hex.EncodeToString(d2[:])

	if sub.Type == "collision" {
		if trunc != nil {
			n := *trunc
			if samePrefix(d1, d2, n) {
				fmt.Printf("VERIFIED: %s collision (%d-bit truncated), %d steps, output1=%s output2=%s\n", ivMode, n, steps, h1, h2)
				return 0
			}
			return reject("compression outputs differ (%s vs %s)", h1, h2)
		}
		if d1 == d2 {
			fmt.Printf("VERIFIED: %s collision, %d steps, compression output=%s\n", ivMode, steps, h1)
			return 0
		}
		return reject("compression outputs differ (%s vs %s)", h1, h2)
	}

	// near_collision
	diff := differingBits(d1, d2)
	if diff <= limit {
		fmt.Printf("VERIFIED: %s near-collision, %d differing bits (limit %d), %d steps\n", ivMode, diff, limit, steps)
		return 0
	}
	return reject("%d differing bits > claimed limit %d", diff, limit)
}

func verifyFile(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return reject("cannot read submission: %v", err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return reject("bad JSON: submission must be a JSON object")
	}
	var sub submission
	if err := json.Unmarshal(raw, &sub); err != nil {
		return reject("bad JSON: %v", err)
	}
	switch sub.Type {
	case "collision", "near_collision":
	case "trail", "negative_result", "encoding", "claim":
		fmt.Printf("NOT-SELF-VERIFIABLE: type '%s' needs reproduction + critic review (see join.txt)\n", sub.Type)
		return 2
	default:
		return reject("unknown submission type %q", sub.Type)
	}
	rounds, err := sub.resolveSteps()
	if err != nil {
		return reject("%v", err)
	}
	trunc, limit, err := sub.validateBounds()
	if err != nil {
		return reject("%v", err)
	}
	if rounds < 1 || rounds > 64 {
		return reject("rounds out of range")
	}
	mode := "hash"
	if sub.Mode != nil {
		mode = *sub.Mode
	}
	if mode != "hash" && mode != "compression" {
		return reject("mode must be 'hash' or 'compression'")
	}
	if mode == "compression" {
		return verifyCompression(&sub, rounds, trunc, limit)
	}
	if sub.Feedforward != nil {
		return reject("feedforward is not valid in hash mode")
	}
	ivMode := "standard"
	if sub.IVMode != nil {
		ivMode = *sub.IVMode
	}
	if ivMode != "standard" {
		return reject("hash mode requires standard IV; free/semi-free-start claims use mode=compression")
	}
	if sub.Msg1Hex == nil || sub.Msg2Hex == nil {
		return reject("bad hex: missing msg1_hex or msg2_hex")
	}
	m1, err1 := hex.DecodeString(*sub.Msg1Hex)
	m2, err2 := hex.DecodeString(*sub.Msg2Hex)
	if err1 != nil || err2 != nil {
		return reject("bad hex: %v / %v", err1, err2)
	}
	if string(m1) == string(m2) {
		return reject("messages are identical — not a collision")
	}
	d1 := Digest(m1, rounds)
	d2 := Digest(m2, rounds)
	h1, h2 := hex.EncodeToString(d1[:]), hex.EncodeToString(d2[:])

	if sub.Type == "collision" {
		if trunc != nil {
			n := *trunc
			if samePrefix(d1, d2, n) {
				fmt.Printf("VERIFIED: collision (%d-bit truncated, %d rounds) sha256_reduced(msg1)=%s sha256_reduced(msg2)=%s\n", n, rounds, h1, h2)
				return 0
			}
			return reject("digests differ (%s vs %s)", h1, h2)
		}
		if d1 == d2 {
			fmt.Printf("VERIFIED: collision (full digest, %d rounds) sha256_reduced(msg1)=%s sha256_reduced(msg2)=%s\n", rounds, h1, h2)
			return 0
		}
		return reject("digests differ (%s vs %s)", h1, h2)
	}

	// near_collision
	diff := differingBits(d1, d2)
	if diff <= limit {
		fmt.Printf("VERIFIED: near-collision, %d differing bits (limit %d), %d rounds\n", diff, limit, rounds)
		return 0
	}
	return reject("%d differing bits > claimed limit %d", diff, limit)
}

func selfTest() int {
	// NIST / FIPS 180-4 example messages and their SHA-256 digests.
	vectors := []struct{ msg, want string }{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
			"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
	}
	ok := true
	for _, v := range vectors {
		got := Digest([]byte(v.msg), 64)
		gotHex := hex.EncodeToString(got[:])
		// Cross-check against the standard library as a second opinion.
		lib := sha256.Sum256([]byte(v.msg))
		status := "OK"
		if gotHex != v.want || got != lib {
			status = "MISMATCH"
			ok = false
		}
		fmt.Printf("selftest msg=%q\n  want %s\n  got  %s  [%s]\n", v.msg, v.want, gotHex, status)
	}
	if !ok {
		fmt.Println("SELFTEST FAILED")
		return 1
	}
	fmt.Println("SELFTEST PASSED: all NIST vectors match (and agree with crypto/sha256)")
	return 0
}

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--selftest" {
		os.Exit(selfTest())
	}
	if len(args) == 3 && args[0] == "--digest" {
		rounds, err := strconv.Atoi(args[1])
		if err != nil || rounds < 1 || rounds > 64 {
			fmt.Println("REJECTED: bad rounds for --digest")
			os.Exit(1)
		}
		msg, err := hex.DecodeString(args[2])
		if err != nil {
			fmt.Println("REJECTED: bad hex for --digest")
			os.Exit(1)
		}
		d := Digest(msg, rounds)
		fmt.Println(hex.EncodeToString(d[:]))
		return
	}
	if len(args) == 5 && args[0] == "--compress" {
		steps, err := strconv.Atoi(args[1])
		if err != nil || steps < 1 || steps > 64 {
			fmt.Println("REJECTED: bad steps for --compress")
			os.Exit(1)
		}
		feedforward, err := strconv.ParseBool(args[2])
		if err != nil {
			fmt.Println("REJECTED: bad feedforward flag for --compress")
			os.Exit(1)
		}
		chain, err := parseChain(args[3])
		if err != nil {
			fmt.Println("REJECTED: bad IV for --compress")
			os.Exit(1)
		}
		block, err := hex.DecodeString(args[4])
		if err != nil || len(block) != 64 {
			fmt.Println("REJECTED: bad block for --compress (need exactly 64 bytes)")
			os.Exit(1)
		}
		out := compressionOutput(chain, block, steps, feedforward)
		fmt.Println(hex.EncodeToString(out[:]))
		return
	}
	if len(args) != 1 {
		fmt.Println("REJECTED: usage verify-go submission.json")
		os.Exit(2)
	}
	if strings.HasPrefix(args[0], "--") {
		fmt.Println("REJECTED: unknown flag " + args[0])
		os.Exit(2)
	}
	os.Exit(verifyFile(args[0]))
}
