package security

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestSanitizeFilename(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "simple file", in: "photo.jpg", want: "photo.jpg"},
		{name: "posix path traversal", in: "../../etc/passwd", want: "passwd"},
		{name: "windows path traversal", in: `..\..\Windows\System32\cmd.exe`, want: "cmd.exe"},
		{name: "dotfile traversal", in: "../../.bashrc", want: "bashrc"},
		{name: "leading multiple dots", in: "...secret.env", want: "secret.env"},
		{name: "dot only", in: ".", want: DefaultFilename},
		{name: "dotdot only", in: "..", want: DefaultFilename},
		{name: "trailing slash empty base", in: "../../", want: DefaultFilename},
		{name: "empty string", in: "", want: DefaultFilename},
		{name: "whitespace and dots only", in: "  ...  ", want: DefaultFilename},
		{name: "NUL and control bytes", in: "hi\x00\x07\x1f\r\n.txt", want: "hi.txt"},
		{name: "unicode bidi RLO extension spoof", in: "invoice_\u202egpj.exe", want: "invoice_gpj.exe"},
		{name: "windows illegal chars", in: `a<b>c:d"e|f?g*h.txt`, want: "a_b_c_d_e_f_g_h.txt"},
		{name: "windows reserved CON", in: "CON", want: "_CON"},
		{name: "windows reserved lowercase with ext", in: "nul.txt", want: "_nul.txt"},
		{name: "windows reserved COM1 with space", in: "COM1 .log", want: "_COM1 .log"},
		{name: "windows reserved LPT9", in: "lpt9.tar.gz", want: "_lpt9.tar.gz"},
		{name: "trailing dots stripped", in: "report.pdf...", want: "report.pdf"},
		{name: "preserves unicode names", in: "旅行写真_2026.png", want: "旅行写真_2026.png"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := SanitizeFilename(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeFilename(%q) = %q, want %q", tc.in, got, tc.want)
			}
			assertSanitizedInvariants(t, got)
		})
	}
}

func TestSanitizeFilenameLengthAndUTF8(t *testing.T) {
	t.Parallel()

	// 100 3-byte Japanese runes (300 bytes) + ".jpg" (4 bytes) = 304 bytes -> must truncate cleanly preserving .jpg.
	longUTF8 := strings.Repeat("あ", 100) + ".jpg"
	got := SanitizeFilename(longUTF8)
	assertSanitizedInvariants(t, got)

	if !strings.HasSuffix(got, ".jpg") {
		t.Fatalf("expected .jpg extension preserved, got %q", got)
	}
	if len(got) > MaxFilenameBytes {
		t.Fatalf("len(got) = %d, exceeds %d", len(got), MaxFilenameBytes)
	}

	// Compound extension preservation.
	longTar := strings.Repeat("a", 300) + ".tar.gz"
	gotTar := SanitizeFilename(longTar)
	assertSanitizedInvariants(t, gotTar)
	if !strings.HasSuffix(gotTar, ".tar.gz") {
		t.Fatalf("expected .tar.gz preserved, got %q", gotTar)
	}
}

func TestCollisionName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		base  string
		index int
		want  string
	}{
		{base: "photo.jpg", index: 0, want: "photo.jpg"},
		{base: "photo.jpg", index: 1, want: "photo (1).jpg"},
		{base: "photo.jpg", index: 42, want: "photo (42).jpg"},
		{base: "archive.tar.gz", index: 2, want: "archive (2).tar.gz"},
		{base: "README", index: 3, want: "README (3)"},
	}

	for _, tc := range tests {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			got := CollisionName(tc.base, tc.index)
			if got != tc.want {
				t.Fatalf("CollisionName(%q, %d) = %q, want %q", tc.base, tc.index, got, tc.want)
			}
			assertSanitizedInvariants(t, got)
		})
	}

	// Boundary test: 255-byte base name with collision suffix must remain <= 255 bytes.
	maxBase := strings.Repeat("x", MaxFilenameBytes-4) + ".mp4"
	got := CollisionName(maxBase, 12)
	assertSanitizedInvariants(t, got)
	if !strings.HasSuffix(got, " (12).mp4") {
		t.Fatalf("CollisionName on max-length base = %q, want suffix \" (12).mp4\"", got)
	}
}

func FuzzSanitizeFilename(f *testing.F) {
	seeds := []string{
		"",
		".",
		"..",
		"...",
		"../../.bashrc",
		`..\..\Windows\System32\CON.txt`,
		"photo.jpg",
		"invoice_\u202egpj.exe",
		"bad\x00name\x1f.png",
		"CON",
		"NUL   .txt",
		"COM1.exe",
		string([]byte{0xff, 0xfe, 0xfd}) + ".bin",
		strings.Repeat("あ", 120) + ".tar.gz",
		strings.Repeat("a", 300) + "." + strings.Repeat("b", 300),
		"CON" + strings.Repeat(" ", 252) + ".txt",
		"CON" + strings.Repeat("\u00a0", 150) + ".txt",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		got := SanitizeFilename(raw)
		assertSanitizedInvariants(t, got)

		// Also assert CollisionName stays safe for any fuzzed output.
		coll := CollisionName(got, 1)
		assertSanitizedInvariants(t, coll)
	})
}

func assertSanitizedInvariants(t *testing.T, name string) {
	t.Helper()

	if name == "" {
		t.Fatal("sanitized filename is empty")
	}
	if name == "." || name == ".." {
		t.Fatalf("sanitized filename is traversal token %q", name)
	}
	if strings.HasPrefix(name, ".") {
		t.Fatalf("sanitized filename %q starts with '.'", name)
	}
	if strings.HasSuffix(name, ".") {
		t.Fatalf("sanitized filename %q ends with '.'", name)
	}
	if !utf8.ValidString(name) {
		t.Fatalf("sanitized filename %q is not valid UTF-8", name)
	}
	if len(name) > MaxFilenameBytes {
		t.Fatalf("sanitized filename len %d > %d: %q", len(name), MaxFilenameBytes, name)
	}
	if strings.ContainsAny(name, "/\\\x00<>:\"|?*") {
		t.Fatalf("sanitized filename %q contains forbidden characters", name)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			t.Fatalf("sanitized filename %q contains control rune %U", name, r)
		}
		if isBidiControl(r) {
			t.Fatalf("sanitized filename %q contains bidi control rune %U", name, r)
		}
	}

	stem := name
	if dot := strings.IndexByte(name, '.'); dot >= 0 {
		stem = name[:dot]
	}
	if _, reserved := windowsReservedNames[strings.ToUpper(strings.TrimSpace(stem))]; reserved {
		t.Fatalf("sanitized filename %q has Windows reserved stem %q", name, stem)
	}

	// Idempotency invariant.
	if again := SanitizeFilename(name); again != name {
		t.Fatalf("SanitizeFilename not idempotent: first=%q second=%q", name, again)
	}
}
