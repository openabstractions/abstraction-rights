//go:build oa_identitytest && windows

package rights

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procBeginUpdateResource = kernel32.NewProc("BeginUpdateResourceW")
	procUpdateResource      = kernel32.NewProc("UpdateResourceW")
	procEndUpdateResource   = kernel32.NewProc("EndUpdateResourceW")
)

// versionedBuild is one build of the test app as appBuild makes it, with a
// version resource naming product "Example Dev Chat" and original file name
// Chat.exe, as a developer's own build carries.
func versionedBuild(t *testing.T, tag string) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "versioned.exe")
	if err := os.WriteFile(path, data, 0o700); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(path)
	h, _, callErr := procBeginUpdateResource.Call(uintptr(unsafe.Pointer(name)), 0)
	if h == 0 {
		t.Fatalf("BeginUpdateResource: %v", callErr)
	}
	info := vnode("VS_VERSION_INFO", fixedFileInfo(),
		vnode("StringFileInfo", nil, vnode("040904b0", nil,
			vnode("FileDescription", vtext("Example Dev Chat")),
			vnode("OriginalFilename", vtext("Chat.exe")),
			vnode("ProductName", vtext("Example Dev Chat")))),
		vnode("VarFileInfo", nil, vnode("Translation", []byte{0x09, 0x04, 0xb0, 0x04}))).encode()
	const rtVersion, langEnUS = 16, 0x409
	if ok, _, callErr := procUpdateResource.Call(h, rtVersion, 1, langEnUS, uintptr(unsafe.Pointer(&info[0])), uintptr(len(info))); ok == 0 {
		procEndUpdateResource.Call(h, 1)
		t.Fatalf("UpdateResource: %v", callErr)
	}
	if ok, _, callErr := procEndUpdateResource.Call(h, 0); ok == 0 {
		t.Fatalf("EndUpdateResource: %v", callErr)
	}
	versioned, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return append(versioned, []byte("\x00oa-publisher-test-build:"+tag)...)
}

// fixedFileInfo is a VS_FIXEDFILEINFO with its signature and version 1.0.
func fixedFileInfo() []byte {
	b := make([]byte, 52)
	binary.LittleEndian.PutUint32(b[0:], 0xFEEF04BD)
	binary.LittleEndian.PutUint32(b[4:], 0x00010000)
	binary.LittleEndian.PutUint32(b[8:], 0x00010000)
	binary.LittleEndian.PutUint32(b[16:], 0x00010000)
	return b
}

type versionBlock struct {
	key      string
	value    []byte
	text     bool
	children []versionBlock
}

func vnode(key string, value []byte, children ...versionBlock) versionBlock {
	return versionBlock{key: key, value: value, children: children}
}

func vtext(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return append(out, 0, 0)
}

func (n versionBlock) encode() []byte {
	out := make([]byte, 6)
	out = append(out, vtext(n.key)...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	valueLength := len(n.value)
	text := n.key != "VS_VERSION_INFO" && n.key != "Translation" && n.value != nil
	if text {
		valueLength /= 2
	}
	out = append(out, n.value...)
	for _, c := range n.children {
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
		out = append(out, c.encode()...)
	}
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	binary.LittleEndian.PutUint16(out[2:], uint16(valueLength))
	if text || n.value == nil {
		binary.LittleEndian.PutUint16(out[4:], 1)
	}
	return out
}
