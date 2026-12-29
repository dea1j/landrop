package cli

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ErrInvalidByteSize indicates a malformed or out-of-range human byte size string.
var ErrInvalidByteSize = errors.New("invalid byte size")

type sizeUnit struct {
	suffix string
	mult   int64
}

// Ordered longest-suffix-first so "GiB" matches before "B" or "G".
var byteSizeUnits = []sizeUnit{
	{suffix: "tib", mult: 1 << 40},
	{suffix: "gib", mult: 1 << 30},
	{suffix: "mib", mult: 1 << 20},
	{suffix: "kib", mult: 1 << 10},
	{suffix: "tb", mult: 1_000_000_000_000},
	{suffix: "gb", mult: 1_000_000_000},
	{suffix: "mb", mult: 1_000_000},
	{suffix: "kb", mult: 1_000},
	{suffix: "t", mult: 1 << 40},
	{suffix: "g", mult: 1 << 30},
	{suffix: "m", mult: 1 << 20},
	{suffix: "k", mult: 1 << 10},
	{suffix: "b", mult: 1},
}

// ParseByteSize parses human-readable byte sizes such as "5GiB", "500MB", "1024", or "0".
// Negative values, empty strings, and overflows return ErrInvalidByteSize.
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%w: empty value", ErrInvalidByteSize)
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("%w: %q must not be negative", ErrInvalidByteSize, raw)
	}

	lower := strings.ToLower(s)
	mult := int64(1)
	numPart := lower
	for _, u := range byteSizeUnits {
		if strings.HasSuffix(lower, u.suffix) {
			mult = u.mult
			numPart = strings.TrimSpace(strings.TrimSuffix(lower, u.suffix))
			break
		}
	}

	if numPart == "" {
		return 0, fmt.Errorf("%w: %q missing numeric value", ErrInvalidByteSize, raw)
	}

	if !strings.Contains(numPart, ".") {
		val, err := strconv.ParseInt(numPart, 10, 64)
		if err != nil || val < 0 {
			return 0, fmt.Errorf("%w: %q", ErrInvalidByteSize, raw)
		}
		if val > math.MaxInt64/mult {
			return 0, fmt.Errorf("%w: %q overflows int64", ErrInvalidByteSize, raw)
		}
		return val * mult, nil
	}

	fval, err := strconv.ParseFloat(numPart, 64)
	if err != nil || math.IsNaN(fval) || math.IsInf(fval, 0) || fval < 0 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidByteSize, raw)
	}
	scaled := fval * float64(mult)
	if scaled >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("%w: %q overflows int64", ErrInvalidByteSize, raw)
	}
	return int64(math.Round(scaled)), nil
}

// FormatByteSize formats a byte count into a concise IEC human string (e.g., "5.0 GiB").
func FormatByteSize(n int64) string {
	const (
		kib = 1 << 10
		mib = 1 << 20
		gib = 1 << 30
		tib = 1 << 40
	)
	switch {
	case n >= tib:
		return fmt.Sprintf("%.1f TiB", float64(n)/float64(tib))
	case n >= gib:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
