//go:build freebsd

// Package nvtest builds packed libnv nvlists for tests of the native SIOCGWG
// reply parser, so that replies the kernel never produces (malformed ones)
// can be fed to it. It is imported only by tests.
package nvtest

/*
#cgo LDFLAGS: -lnv
#include <sys/types.h>
#include <sys/nv.h>
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"
)

// List is an nvlist under construction. A List added to another with Lists
// is owned by its parent and must not be used again.
type List struct{ nvl *C.nvlist_t }

// New returns an empty List.
func New() *List {
	l := &List{nvl: C.nvlist_create(0)}
	if l.nvl == nil {
		panic("nvtest: nvlist_create failed")
	}
	return l
}

// Binary adds a binary value.
func (l *List) Binary(key string, b []byte) *List {
	k := C.CString(key)
	defer C.free(unsafe.Pointer(k))
	var p unsafe.Pointer
	if len(b) > 0 {
		p = C.CBytes(b)
		defer C.free(p)
	}
	C.nvlist_add_binary(l.nvl, k, p, C.size_t(len(b)))
	return l
}

// Number adds a number value.
func (l *List) Number(key string, v uint64) *List {
	k := C.CString(key)
	defer C.free(unsafe.Pointer(k))
	C.nvlist_add_number(l.nvl, k, C.uint64_t(v))
	return l
}

// Lists moves children into l as an nvlist array.
func (l *List) Lists(key string, children ...*List) *List {
	k := C.CString(key)
	defer C.free(unsafe.Pointer(k))
	n := len(children)
	arr := (**C.nvlist_t)(C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof((*C.nvlist_t)(nil)))))
	if arr == nil {
		panic("nvtest: calloc failed")
	}
	s := unsafe.Slice(arr, n)
	for i, c := range children {
		s[i] = c.nvl
		c.nvl = nil
	}
	C.nvlist_move_nvlist_array(l.nvl, k, arr, C.size_t(n))
	return l
}

// Pack packs and destroys l.
func (l *List) Pack() []byte {
	if e := C.nvlist_error(l.nvl); e != 0 {
		panic("nvtest: nvlist in error state")
	}
	var size C.size_t
	p := C.nvlist_pack(l.nvl, &size)
	C.nvlist_destroy(l.nvl)
	l.nvl = nil
	if p == nil {
		panic("nvtest: nvlist_pack failed")
	}
	defer C.free(p)
	return C.GoBytes(p, C.int(size))
}
