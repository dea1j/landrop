package qrterm

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRenderString(t *testing.T) {
	t.Parallel()

	sampleURL := "http://192.168.1.42:8080/?t=AbCdEfGhIjKlMnOpQrStUv"

	t.Run("rejects empty content", func(t *testing.T) {
		t.Parallel()
		_, err := RenderString("", Options{})
		if !errors.Is(err, ErrEmptyContent) {
			t.Fatalf("RenderString(\"\") error = %v, want ErrEmptyContent", err)
		}
	})

	t.Run("unicode half-block is compact and framed by quiet zone", func(t *testing.T) {
		t.Parallel()
		out, err := RenderString(sampleURL, Options{})
		if err != nil {
			t.Fatalf("RenderString() unexpected error: %v", err)
		}

		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) == 0 {
			t.Fatal("rendered QR has no lines")
		}
		// Version 3 QR (29x29) + 4 quiet-zone modules = 33 -> 17 half-block lines.
		if len(lines) > 22 {
			t.Fatalf("expected compact QR <= 22 terminal lines, got %d", len(lines))
		}

		// With default quietZone=2 and Invert=false, the entire first line is solid '█'.
		firstRunes := []rune(lines[0])
		for i, r := range firstRunes {
			if r != '█' {
				t.Fatalf("quiet-zone top row col %d = %q, want '█'", i, r)
			}
		}

		// Verify consistent width and only valid half-block runes.
		for rowIdx, line := range lines {
			runes := []rune(line)
			if len(runes) != len(firstRunes) {
				t.Fatalf("line %d width = %d, want %d", rowIdx, len(runes), len(firstRunes))
			}
			for _, r := range runes {
				switch r {
				case '█', '▀', '▄', ' ':
				default:
					t.Fatalf("unexpected rune %q in unicode QR output", r)
				}
			}
		}
	})

	t.Run("invert flips polarity cleanly", func(t *testing.T) {
		t.Parallel()
		normal, err := RenderString(sampleURL, Options{Invert: false})
		if err != nil {
			t.Fatalf("normal RenderString() error: %v", err)
		}
		inverted, err := RenderString(sampleURL, Options{Invert: true})
		if err != nil {
			t.Fatalf("inverted RenderString() error: %v", err)
		}
		if normal == inverted {
			t.Fatal("inverted QR output matched normal output")
		}
		// Top border line in inverted mode (quietZone=2) must be all spaces.
		firstLine := strings.Split(inverted, "\n")[0]
		if strings.Trim(firstLine, " ") != "" {
			t.Fatalf("inverted top quiet-zone line = %q, want all spaces", firstLine)
		}
	})

	t.Run("ASCII mode uses only hash and space and is ~2x taller", func(t *testing.T) {
		t.Parallel()
		uni, err := RenderString(sampleURL, Options{ASCII: false})
		if err != nil {
			t.Fatalf("unicode RenderString() error: %v", err)
		}
		ascii, err := RenderString(sampleURL, Options{ASCII: true})
		if err != nil {
			t.Fatalf("ASCII RenderString() error: %v", err)
		}

		for _, r := range ascii {
			if r != '#' && r != ' ' && r != '\n' {
				t.Fatalf("unexpected rune %q in ASCII QR output", r)
			}
		}

		uniLines := len(strings.Split(strings.TrimSuffix(uni, "\n"), "\n"))
		asciiLines := len(strings.Split(strings.TrimSuffix(ascii, "\n"), "\n"))
		if asciiLines < uniLines*2-1 {
			t.Fatalf("expected ASCII lines (%d) to be ~2x unicode lines (%d)", asciiLines, uniLines)
		}
	})

	t.Run("Render writes identical output to writer", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		if err := Render(&buf, sampleURL, Options{}); err != nil {
			t.Fatalf("Render() error: %v", err)
		}
		want, err := RenderString(sampleURL, Options{})
		if err != nil {
			t.Fatalf("RenderString() error: %v", err)
		}
		if buf.String() != want {
			t.Fatal("Render() output did not match RenderString()")
		}
	})
}
