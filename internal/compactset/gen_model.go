//go:build ignore

// Generate the format-v5 code_model.bin in the current directory. Inputs are
// one absolute name per line (optional tab-separated metadata is ignored).
// The shipped file was generated with:
//
//	go run gen_model.go {1hosts,oisd,pro,stevenblack,tif,ultimate,urlhaus}.tsv
//
// SHA256 of the input snapshots in that order:
//
//	3a4ab755739681f60b230e25044b8e151c5e1bebbe47095640fd80fa0115e385
//	0ddac043d6d7637acb28552fc5e2470208c8e7da44d17296ed7c34a5e440f2a1
//	b7bfb76cf325188eb4e04962af3cc066928140abd9000785a3d8d2e3adcdb152
//	334f6929b2fc0f613c324b4ef70136d0077bba93fd65e03bf68366c61660d066
//	cd2effa594854266da373ba53babaf8a06c05fbf25a2dc5500425599279ea57a
//	7c19ad14e93708973dbb262871a5fab62225c74045ae90a5399b6626c148b233
//	64fbc70fe205203bec3b2ca31d035d206e3183071902fe2b7b1f76caa86af541
//
// Changing these tables changes on-disk keys and requires a format bump.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"hash/crc32"
	"log"
	"os"
	"slices"
)

const (
	alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_*."
	n        = len(alphabet) + 1
	dot      = n - 2
	tld      = n * n
	start    = tld + n
	rows     = 512
)

type row [n]int64
type counts [start + 1]row

var sym = func() (s [256]int) {
	for i := range s {
		s[i] = n - 1
	}
	for i := range alphabet {
		s[alphabet[i]] = i
	}
	return
}()

func (f *counts) count(name []byte, extra string) {
	ctx := start
	add := func(c byte) {
		s := sym[c]
		f[ctx][s]++
		switch {
		case s == dot:
			ctx = dot*n + dot
		case ctx >= tld:
			ctx = tld + s
		default:
			ctx = ctx%n*n + s
		}
	}
	for end := len(name) - 1; ; {
		i := bytes.LastIndexByte(name[:end], '.')
		for _, c := range name[i+1 : end] {
			add(c)
		}
		if i < 0 {
			break
		}
		add('.')
		end = i
	}
	for i := range extra {
		add(extra[i])
	}
}

func (f *counts) train(path string) {
	file, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	var local counts
	var size int64
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		name, _, _ := bytes.Cut(sc.Bytes(), []byte("\t"))
		if len(name) == 0 || name[len(name)-1] != '.' {
			log.Fatalf("%s: expected absolute name: %q", path, name)
		}
		// Hold out the same names across all publishers. Include a wildcard
		// feed's worth of patterns and some service labels in the blend.
		h := crc32.ChecksumIEEE(name)
		if h%5 == 0 {
			continue
		}
		extra := ""
		switch {
		case h%1024 == 1:
			extra = "._tcp._https"
		case h%8 == 0:
			extra = ".*"
		}
		local.count(name, extra)
		size++
	}
	if err := sc.Err(); err != nil {
		log.Fatal(err)
	}
	if size == 0 {
		log.Fatal("no training names: ", path)
	}
	for i, r := range local {
		for j, v := range r {
			f[i][j] += (v*1000000 + size/2) / size
		}
	}
}

// Raise a uniform prior only as much as needed to fit 12-bit codes.
func (r row) lengths() [n]byte {
	for prior := int64(1); ; prior *= 2 {
		var weights [2 * n]int64
		var parent [2 * n]int
		var queue [n]int
		for i, v := range r {
			weights[i] = v + prior
			queue[i] = i
		}
		q := queue[:]
		for j := n; len(q) > 1; j++ {
			slices.SortFunc(q, func(a, b int) int {
				if weights[a] != weights[b] {
					return cmp.Compare(weights[a], weights[b])
				}
				return a - b
			})
			a, b := q[0], q[1]
			parent[a] = j
			parent[b] = j
			weights[j] = weights[a] + weights[b]
			q = q[1:]
			q[0] = j
		}
		var widths [n]byte
		for i := range r {
			for j := i; parent[j] != 0; j = parent[j] {
				widths[i]++
			}
		}
		if slices.Max(widths[:]) <= 12 {
			return widths
		}
	}
}

// Reserve a row per preceding symbol. Give the remaining rows to the
// contexts where the second symbol saves the most bits, then retrain the
// shared rows without those contexts. Keep TLD statistics separate.
func (f *counts) build() []byte {
	var shared [n]row
	for i, r := range f[:tld] {
		for j, v := range r {
			shared[i%n][j] += v
		}
	}
	var fallback [n][n]byte
	for i, r := range shared {
		fallback[i] = r.lengths()
	}
	var gain [tld]int64
	var order [tld]int
	for i, r := range f[:tld] {
		order[i] = i
		for j, l := range r.lengths() {
			gain[i] += r[j] * (int64(fallback[i%n][j]) - int64(l))
		}
	}
	slices.SortFunc(order[:], func(a, b int) int {
		if gain[a] != gain[b] {
			return cmp.Compare(gain[b], gain[a])
		}
		return a - b
	})
	var index [start + 1]uint16
	var table [rows]row
	for i := range tld {
		index[i] = uint16(i % n)
	}
	for i := tld; i <= start; i++ {
		index[i] = uint16(n + i - tld)
		table[index[i]] = f[i]
	}
	for k, i := range order[:rows-2*n-1] {
		index[i] = uint16(2*n + 1 + k)
		table[index[i]] = f[i]
		for j, v := range f[i] {
			shared[i%n][j] -= v
		}
	}
	copy(table[:], shared[:])
	var data []byte
	for _, i := range index {
		data = binary.LittleEndian.AppendUint16(data, i)
	}
	for i, r := range table {
		for j, v := range r.lengths() {
			if (i*n+j)%2 == 0 {
				data = append(data, v)
			} else {
				data[len(data)-1] |= v << 4
			}
		}
	}
	return data
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: go run gen_model.go LIST...")
	}
	var f counts
	for _, path := range os.Args[1:] {
		f.train(path)
	}
	if err := os.WriteFile("code_model.bin", f.build(), 0644); err != nil {
		log.Fatal(err)
	}
}
