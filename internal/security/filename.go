package security

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxFilenameBytes caps sanitized filenames to 255 UTF-8 bytes (POSIX/APFS/NTFS safe).
	MaxFilenameBytes = 255
	// DefaultFilename is returned when an input filename reduces to empty or unsafe tokens.
	DefaultFilename = "file"

	maxPreservedExtBytes = 32
)

// windowsReservedNames holds device names illegal as stems on Windows filesystems.
var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeFilename converts an untrusted filename into a safe, single-component filename.
//
// Guarantees for every possible input string:
//   - Non-empty, valid UTF-8, and <= MaxFilenameBytes (255 bytes)
//   - Contains no path separators ('/', '\\'), NUL, control chars, bidi overrides, or Windows-illegal chars
//   - Never starts with '.' (blocks '.', '..', and hidden dotfiles like '.bashrc')
//   - Never matches a Windows reserved device name (CON, NUL, COM1, etc.)
//   - Idempotent: SanitizeFilename(SanitizeFilename(x)) == SanitizeFilename(x)
func SanitizeFilename(raw string) string {
	// 1. Ensure valid UTF-8 and isolate the final path component across both '/' and '\'.
	clean := strings.ToValidUTF8(raw, "")
	clean = extractBaseComponent(clean)

	// 2. Filter control characters, bidi spoofing runes, and Windows-illegal filename chars.
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if unicode.IsControl(r) || isBidiControl(r) {
			continue
		}
		if isIllegalFilenameRune(r) {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	clean = b.String()

	// 3. Strip leading/trailing whitespace, trailing dots, and leading dots (blocks dotfiles & '..').
	clean = trimUnsafeEdges(clean)
	if clean == "" {
		return DefaultFilename
	}

	// 4. Neutralize Windows reserved device names (e.g. CON, NUL.txt -> _CON, _NUL.txt).
	clean = neutralizeReservedName(clean)

	// 5. Enforce MaxFilenameBytes while preserving extensions and UTF-8 rune boundaries.
	clean = truncateFilename(clean, MaxFilenameBytes)

	// 6. Re-trim edges in case truncation exposed trailing whitespace or dots.
	clean = trimUnsafeEdges(clean)
	if clean == "" {
		return DefaultFilename
	}

	// 7. Re-check reserved names in case truncation reduced stem to a reserved name (e.g. "CON..." -> "CON").
	clean = neutralizeReservedName(clean)
	if len(clean) > MaxFilenameBytes {
		clean = truncateFilename(clean, MaxFilenameBytes)
		clean = trimUnsafeEdges(clean)
	}
	if clean == "" {
		return DefaultFilename
	}

	return clean
}

// CollisionName formats a collision-resolved filename such as "photo (1).jpg" while
// guaranteeing the result stays valid UTF-8 and within MaxFilenameBytes.
func CollisionName(sanitizedBase string, index int) string {
	base := SanitizeFilename(sanitizedBase)
	if index <= 0 {
		return base
	}

	suffix := fmt.Sprintf(" (%d)", index)
	stem, ext := SplitStemAndExt(base)

	maxStemBytes := MaxFilenameBytes - len(suffix) - len(ext)
	if maxStemBytes <= 0 {
		// Extension itself is unusually long relative to index suffix; drop extension to fit safely.
		ext = ""
		maxStemBytes = MaxFilenameBytes - len(suffix)
	}
	if maxStemBytes <= 0 {
		return DefaultFilename
	}

	stem = truncateUTF8Bytes(stem, maxStemBytes)
	stem = trimTrailingSpaceAndDots(stem)
	if stem == "" {
		stem = DefaultFilename
	}

	return stem + suffix + ext
}

// SplitStemAndExt splits a sanitized filename into stem and extension, preserving
// common compound archive extensions (e.g. ".tar.gz") when reasonable in length.
func SplitStemAndExt(name string) (stem, ext string) {
	lower := strings.ToLower(name)
	for _, compound := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"} {
		if strings.HasSuffix(lower, compound) && len(name) > len(compound) {
			cut := len(name) - len(compound)
			return name[:cut], name[cut:]
		}
	}

	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || dot == len(name)-1 {
		return name, ""
	}
	ext = name[dot:]
	if len(ext) > maxPreservedExtBytes {
		return name, ""
	}
	return name[:dot], ext
}

func extractBaseComponent(s string) string {
	idx := strings.LastIndexAny(s, "/\\")
	if idx < 0 {
		return s
	}
	return s[idx+1:]
}

func trimUnsafeEdges(s string) string {
	for {
		prev := s
		s = strings.TrimSpace(s)
		s = strings.TrimLeft(s, ".")
		s = strings.TrimRight(s, ".")
		if s == prev {
			return s
		}
	}
}

func neutralizeReservedName(name string) string {
	stem := name
	if dot := strings.IndexByte(name, '.'); dot >= 0 {
		stem = name[:dot]
	}
	stem = strings.TrimSpace(stem)
	if _, reserved := windowsReservedNames[strings.ToUpper(stem)]; reserved {
		return "_" + name
	}
	return name
}

func truncateFilename(name string, maxBytes int) string {
	if len(name) <= maxBytes {
		return name
	}

	stem, ext := SplitStemAndExt(name)
	if ext != "" && len(ext) < maxBytes {
		allowedStem := maxBytes - len(ext)
		truncatedStem := truncateUTF8Bytes(stem, allowedStem)
		truncatedStem = trimTrailingSpaceAndDots(truncatedStem)
		if truncatedStem != "" {
			return truncatedStem + ext
		}
	}

	return truncateUTF8Bytes(name, maxBytes)
}

func trimTrailingSpaceAndDots(s string) string {
	return strings.TrimRightFunc(s, func(r rune) bool {
		return r == '.' || unicode.IsSpace(r)
	})
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i, r := range s {
		rLen := utf8.RuneLen(r)
		if rLen < 0 {
			rLen = 1
		}
		if i+rLen > maxBytes {
			break
		}
		cut = i + rLen
	}
	return s[:cut]
}

func isIllegalFilenameRune(r rune) bool {
	switch r {
	case '/', '\\', '<', '>', ':', '"', '|', '?', '*':
		return true
	default:
		return false
	}
}

// isBidiControl identifies Unicode bidirectional override and isolate characters
// commonly abused to spoof file extensions (e.g., U+202E RIGHT-TO-LEFT OVERRIDE).
func isBidiControl(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x202A, // LEFT-TO-RIGHT EMBEDDING
		0x202B, // RIGHT-TO-LEFT EMBEDDING
		0x202C, // POP DIRECTIONAL FORMATTING
		0x202D, // LEFT-TO-RIGHT OVERRIDE
		0x202E, // RIGHT-TO-LEFT OVERRIDE
		0x2066, // LEFT-TO-RIGHT ISOLATE
		0x2067, // RIGHT-TO-LEFT ISOLATE
		0x2068, // FIRST STRONG ISOLATE
		0x2069: // POP DIRECTIONAL ISOLATE
		return true
	default:
		return false
	}
}
