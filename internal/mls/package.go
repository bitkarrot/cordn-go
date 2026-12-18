// Package mls reads only the key-package fields used for Cordn admission.
package mls

import (
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

type reader struct {
	data []byte
	bad  bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.data) {
		r.bad = true
		return nil
	}
	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *reader) u16() uint16 {
	b := r.take(2)
	if r.bad {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

// ts-mls uses the high two bits to select a 1, 2 or 4 byte length.
func (r *reader) vector() []byte {
	first := r.take(1)
	if r.bad || first[0]>>6 == 3 {
		r.bad = true
		return nil
	}
	n := int(first[0] & 63)
	nBytes := (1 << (first[0] >> 6)) - 1
	if len(r.data) < nBytes {
		r.bad = true
		return nil
	}
	for _, b := range r.take(nBytes) {
		n = n<<8 | int(b)
	}
	return r.take(n)
}

// Inspect does not validate MLS signatures. Clients remain responsible for MLS.
func Inspect(data []byte) (identity string, lastResort bool, err error) {
	invalid := errors.New("invalid MLS key package")
	r := reader{data: data}
	if r.u16() != 1 {
		return "", false, invalid
	}
	r.u16()       // cipher suite
	for range 3 { // init, HPKE and signature public keys
		r.vector()
	}
	if r.u16() != 1 {
		return "", false, invalid
	}
	id := r.vector()
	for range 5 { // capabilities
		r.vector()
	}
	if source := r.take(1); r.bad || source[0] != 1 || !utf8.Valid(id) {
		return "", false, invalid
	}
	r.take(16) // lifetime
	r.vector() // leaf extensions
	r.vector() // leaf signature
	extensions := reader{data: r.vector()}
	r.vector() // package signature
	if r.bad || len(r.data) != 0 {
		return "", false, invalid
	}
	for len(extensions.data) > 0 {
		kind := extensions.u16()
		payload := reader{data: extensions.vector()}
		if extensions.bad {
			return "", false, invalid
		}
		if kind != 6 { // app data dictionary
			continue
		}
		dict := reader{data: payload.vector()}
		if payload.bad || len(payload.data) != 0 {
			return "", false, invalid
		}
		for len(dict.data) > 0 {
			component, value := dict.u16(), dict.vector()
			if dict.bad {
				return "", false, invalid
			}
			if component == 4 && len(value) == 0 {
				return string(id), true, nil
			}
		}
	}
	return string(id), false, nil
}
