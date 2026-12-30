package security

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGenerateTokenAndPIN(t *testing.T) {
	t.Parallel()

	t1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	t2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() second error = %v", err)
	}
	if t1 == t2 {
		t.Fatalf("two generated tokens collided: %q", t1)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(t1)
	if err != nil {
		t.Fatalf("token is not valid RawURLEncoding base64: %v", err)
	}
	if len(decoded) != TokenBytes {
		t.Fatalf("decoded token length = %d bytes, want %d", len(decoded), TokenBytes)
	}

	pin, err := GeneratePIN(0)
	if err != nil {
		t.Fatalf("GeneratePIN(0) error = %v", err)
	}
	if len(pin) != DefaultPINDigits {
		t.Fatalf("GeneratePIN(0) len = %d, want %d", len(pin), DefaultPINDigits)
	}
	for i := range len(pin) {
		if pin[i] < '0' || pin[i] > '9' {
			t.Fatalf("GeneratePIN(0) produced non-digit %q in %q", pin[i], pin)
		}
	}

	if valErr := ValidatePINFormat(pin); valErr != nil {
		t.Fatalf("GeneratePIN(0) output %q failed ValidatePINFormat: %v", pin, valErr)
	}

	minPin, err := GeneratePIN(minPINLength)
	if err != nil {
		t.Fatalf("GeneratePIN(%d) error = %v", minPINLength, err)
	}
	if len(minPin) != minPINLength {
		t.Fatalf("GeneratePIN(%d) len = %d, want %d", minPINLength, len(minPin), minPINLength)
	}
	if valErr := ValidatePINFormat(minPin); valErr != nil {
		t.Fatalf("GeneratePIN(%d) output %q failed ValidatePINFormat: %v", minPINLength, minPin, valErr)
	}

	for _, badLen := range []int{-1, 1, 2, 3, 33, 100} {
		if _, pinErr := GeneratePIN(badLen); !errors.Is(pinErr, ErrInvalidPIN) {
			t.Fatalf("GeneratePIN(%d) error = %v, want ErrInvalidPIN", badLen, pinErr)
		}
	}
}

func TestValidatePINFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		pin     string
		wantErr bool
	}{
		{name: "valid 4 digits", pin: "1234", wantErr: false},
		{name: "valid 6 digits", pin: "048291", wantErr: false},
		{name: "valid alphanumeric", pin: "Drop-2026!", wantErr: false},
		{name: "too short", pin: "123", wantErr: true},
		{name: "too long", pin: strings.Repeat("a", 33), wantErr: true},
		{name: "contains space", pin: "12 34", wantErr: true},
		{name: "contains control char", pin: "1234\n", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidatePINFormat(tc.pin)
			if tc.wantErr && !errors.Is(err, ErrInvalidPIN) {
				t.Fatalf("ValidatePINFormat(%q) err = %v, want ErrInvalidPIN", tc.pin, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidatePINFormat(%q) unexpected err = %v", tc.pin, err)
			}
		})
	}
}

func TestAuthenticatorTokenPINAndCookies(t *testing.T) {
	t.Parallel()

	t.Run("rejects empty token", func(t *testing.T) {
		t.Parallel()
		if _, err := NewAuthenticator("", ""); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("NewAuthenticator empty token err = %v, want ErrInvalidToken", err)
		}
	})

	t.Run("no PIN mode authenticates directly", func(t *testing.T) {
		t.Parallel()
		auth, err := NewRandomAuthenticator(false, "")
		if err != nil {
			t.Fatalf("NewRandomAuthenticator() err = %v", err)
		}
		if auth.PINRequired() || auth.PIN() != "" {
			t.Fatalf("expected PIN disabled, got required=%v pin=%q", auth.PINRequired(), auth.PIN())
		}
		if !auth.VerifyToken(auth.Token()) {
			t.Fatal("VerifyToken(valid) = false")
		}
		if auth.VerifyToken("wrong-token") || auth.VerifyToken("") {
			t.Fatal("VerifyToken accepted invalid token")
		}
		if !auth.VerifyPIN("") {
			t.Fatal("VerifyPIN should return true when PIN is not required")
		}

		cookie, err := auth.IssueCookie(false)
		if err != nil {
			t.Fatalf("IssueCookie() err = %v", err)
		}
		ok, pinOK := auth.VerifyCookie(cookie)
		if !ok || !pinOK {
			t.Fatalf("VerifyCookie() = (%v, %v), want (true, true)", ok, pinOK)
		}
	})

	t.Run("PIN mode prevents forging pinVerified cookie state", func(t *testing.T) {
		t.Parallel()
		auth, err := NewRandomAuthenticator(true, "auto")
		if err != nil {
			t.Fatalf("NewRandomAuthenticator() err = %v", err)
		}
		if !auth.PINRequired() || len(auth.PIN()) != DefaultPINDigits {
			t.Fatalf("expected 6-digit auto PIN, got required=%v pin=%q", auth.PINRequired(), auth.PIN())
		}
		if !auth.VerifyPIN(auth.PIN()) {
			t.Fatal("VerifyPIN(valid) = false")
		}
		if auth.VerifyPIN("0000000") || auth.VerifyPIN("") {
			t.Fatal("VerifyPIN accepted invalid PIN")
		}

		// Issue cookie before PIN verification: authenticated=true, pinVerified=false.
		pendingCookie, err := auth.IssueCookie(false)
		if err != nil {
			t.Fatalf("IssueCookie(false) err = %v", err)
		}
		ok, pinOK := auth.VerifyCookie(pendingCookie)
		if !ok || pinOK {
			t.Fatalf("VerifyCookie(pending) = (%v, %v), want (true, false)", ok, pinOK)
		}

		// Attempt to tamper with state bit "0" -> "1" without server HMAC key.
		parts := strings.Split(pendingCookie, ".")
		if len(parts) != 4 {
			t.Fatalf("unexpected cookie format %q", pendingCookie)
		}
		forged := parts[0] + ".1." + parts[2] + "." + parts[3]
		if forgedOK, forgedPIN := auth.VerifyCookie(forged); forgedOK || forgedPIN {
			t.Fatalf("VerifyCookie accepted forged cookie: (%v, %v)", forgedOK, forgedPIN)
		}

		// Cookie issued by a different Authenticator instance must be rejected.
		other, err := NewAuthenticator(auth.Token(), auth.PIN())
		if err != nil {
			t.Fatalf("NewAuthenticator(other) err = %v", err)
		}
		if otherOK, _ := other.VerifyCookie(pendingCookie); otherOK {
			t.Fatal("other Authenticator accepted cookie signed with different secret")
		}

		// Issue verified cookie after PIN succeeds.
		verifiedCookie, err := auth.IssueCookie(true)
		if err != nil {
			t.Fatalf("IssueCookie(true) err = %v", err)
		}
		ok, pinOK = auth.VerifyCookie(verifiedCookie)
		if !ok || !pinOK {
			t.Fatalf("VerifyCookie(verified) = (%v, %v), want (true, true)", ok, pinOK)
		}

		// Malformed cookies must fail cleanly.
		for _, bad := range []string{"", "v1.1.only3", "v2.1.nonce.sig", "v1.9.nonce.sig", "v1.1.nonce.!!!"} {
			if badOK, badPIN := auth.VerifyCookie(bad); badOK || badPIN {
				t.Fatalf("VerifyCookie(%q) = (%v, %v), want (false, false)", bad, badOK, badPIN)
			}
		}
	})
}
