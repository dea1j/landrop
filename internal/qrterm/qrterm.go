// Package qrterm renders compact, camera-scannable QR codes in terminals.
package qrterm

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"rsc.io/qr"
)

const defaultQuietZone = 2

// ErrEmptyContent indicates an attempt to encode an empty QR payload.
var ErrEmptyContent = errors.New("QR content must not be empty")

// Options configures terminal QR code rendering.
type Options struct {
	// ASCII falls back to plain "##" / "  " characters instead of Unicode half-blocks.
	ASCII bool
	// Invert flips foreground/background polarity.
	// By default (Invert == false), light/quiet-zone modules use solid foreground blocks
	// so dark-background terminals show dark modules inside a bright white border.
	// Set Invert == true for light-background terminals with dark text.
	Invert bool
	// QuietZone sets the border width in QR modules (defaults to 2 when <= 0).
	QuietZone int
	// Level sets the QR error correction level (defaults to qr.L).
	Level qr.Level
}

// Render writes a scannable terminal QR code for content to w.
func Render(w io.Writer, content string, opts Options) error {
	rendered, err := RenderString(content, opts)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, rendered); err != nil {
		return fmt.Errorf("write QR code: %w", err)
	}
	return nil
}

// RenderString encodes content and returns the formatted terminal QR code string.
func RenderString(content string, opts Options) (string, error) {
	if content == "" {
		return "", ErrEmptyContent
	}

	quietZone := opts.QuietZone
	if quietZone <= 0 {
		quietZone = defaultQuietZone
	}

	code, err := qr.Encode(content, opts.Level)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}

	total := code.Size + 2*quietZone

	// isFilled reports whether the foreground glyph should be drawn at (x, y).
	// On dark terminals (Invert == false), white/light cells are filled with foreground
	// characters so phone cameras see dark modules framed by a light quiet zone.
	isFilled := func(x, y int) bool {
		inMatrix := x >= quietZone && x < quietZone+code.Size && y >= quietZone && y < quietZone+code.Size
		isDarkModule := inMatrix && code.Black(x-quietZone, y-quietZone)
		if opts.Invert {
			return isDarkModule
		}
		return !isDarkModule
	}

	var b strings.Builder
	if opts.ASCII {
		b.Grow(total * (total*2 + 1))
		for y := range total {
			for x := range total {
				if isFilled(x, y) {
					b.WriteString("##")
				} else {
					b.WriteString("  ")
				}
			}
			b.WriteByte('\n')
		}
		return b.String(), nil
	}

	rows := (total + 1) / 2
	b.Grow(rows * (total*3 + 1))
	for y := 0; y < total; y += 2 {
		for x := range total {
			top := isFilled(x, y)
			// Pad the trailing half-row (when total is odd) with quiet-zone polarity.
			bottom := !opts.Invert
			if y+1 < total {
				bottom = isFilled(x, y+1)
			}
			b.WriteRune(halfBlock(top, bottom))
		}
		b.WriteByte('\n')
	}

	return b.String(), nil
}

func halfBlock(top, bottom bool) rune {
	switch {
	case top && bottom:
		return '█'
	case top && !bottom:
		return '▀'
	case !top && bottom:
		return '▄'
	default:
		return ' '
	}
}
