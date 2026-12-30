// Package security provides LAN authentication, rate limiting, PIN lockout,
// and hardened filename sanitization for landrop.
package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	// TokenBytes is the cryptographic entropy size for ephemeral session tokens (128 bits).
	TokenBytes = 16
	// CookieSecretBytes is the HMAC-SHA256 signing key size for session cookies (256 bits).
	CookieSecretBytes = 32
	// DefaultPINDigits is the default length for auto-generated numeric PINs.
	DefaultPINDigits = 6

	cookieNonceBytes = 12
	cookieVersion    = "v1"
	minPINLength     = 4
	maxPINLength     = 32
)

var (
	// ErrInvalidToken indicates an empty or malformed token was provided.
	ErrInvalidToken = errors.New("token must not be empty")
	// ErrInvalidPIN indicates a custom PIN failed validation constraints.
	ErrInvalidPIN = errors.New("invalid PIN")
)

// GenerateToken returns a cryptographically random 128-bit URL-safe base64 token.
func GenerateToken() (string, error) {
	buf := make([]byte, TokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// GeneratePIN returns a cryptographically random numeric PIN of the requested digit length.
// If digits == 0, DefaultPINDigits (6) is used. Non-zero lengths outside [4, 32] return ErrInvalidPIN.
func GeneratePIN(digits int) (string, error) {
	if digits == 0 {
		digits = DefaultPINDigits
	}
	if digits < minPINLength || digits > maxPINLength {
		return "", fmt.Errorf("%w: length %d must be between %d and %d", ErrInvalidPIN, digits, minPINLength, maxPINLength)
	}

	const digitsAlphabet = "0123456789"
	ten := big.NewInt(int64(len(digitsAlphabet)))
	var b strings.Builder
	b.Grow(digits)
	for range digits {
		n, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", fmt.Errorf("generate random PIN digit: %w", err)
		}
		b.WriteByte(digitsAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// ValidatePINFormat validates a user-supplied custom PIN.
func ValidatePINFormat(pin string) error {
	if len(pin) < minPINLength || len(pin) > maxPINLength {
		return fmt.Errorf("%w: must be between %d and %d characters", ErrInvalidPIN, minPINLength, maxPINLength)
	}
	for i := range len(pin) {
		ch := pin[i]
		if ch <= 0x20 || ch >= 0x7f {
			return fmt.Errorf("%w: must contain printable non-whitespace ASCII characters", ErrInvalidPIN)
		}
	}
	return nil
}

// Authenticator validates ephemeral LAN tokens, optional PINs, and HMAC-signed session cookies.
type Authenticator struct {
	token        string
	tokenDigest  [sha256.Size]byte
	pin          string
	pinDigest    [sha256.Size]byte
	pinRequired  bool
	cookieSecret []byte
}

// NewAuthenticator creates an Authenticator with an explicit token and optional PIN.
// Pass pin == "" to disable PIN verification.
func NewAuthenticator(token, pin string) (*Authenticator, error) {
	if token == "" {
		return nil, ErrInvalidToken
	}

	pinRequired := pin != ""
	if pinRequired {
		if err := ValidatePINFormat(pin); err != nil {
			return nil, err
		}
	}

	secret := make([]byte, CookieSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate cookie signing secret: %w", err)
	}

	return &Authenticator{
		token:        token,
		tokenDigest:  sha256.Sum256([]byte(token)),
		pin:          pin,
		pinDigest:    sha256.Sum256([]byte(pin)),
		pinRequired:  pinRequired,
		cookieSecret: secret,
	}, nil
}

// NewRandomAuthenticator creates an Authenticator with a fresh 128-bit token.
// When pinEnabled is true and rawPIN is "" or "auto", a 6-digit PIN is generated automatically.
func NewRandomAuthenticator(pinEnabled bool, rawPIN string) (*Authenticator, error) {
	token, err := GenerateToken()
	if err != nil {
		return nil, err
	}

	pin := ""
	if pinEnabled {
		if rawPIN == "" || rawPIN == "auto" {
			pin, err = GeneratePIN(DefaultPINDigits)
			if err != nil {
				return nil, err
			}
		} else {
			pin = rawPIN
		}
	}

	return NewAuthenticator(token, pin)
}

// Token returns the session's ephemeral token.
func (a *Authenticator) Token() string {
	return a.token
}

// PIN returns the session's active PIN, or "" if PIN gating is disabled.
func (a *Authenticator) PIN() string {
	return a.pin
}

// PINRequired reports whether PIN verification is enabled for this session.
func (a *Authenticator) PINRequired() bool {
	return a.pinRequired
}

// VerifyToken checks candidate against the session token in constant time.
func (a *Authenticator) VerifyToken(candidate string) bool {
	if candidate == "" {
		return false
	}
	digest := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(digest[:], a.tokenDigest[:]) == 1
}

// VerifyPIN checks candidate against the session PIN in constant time.
// Returns true immediately when PIN verification is not required.
func (a *Authenticator) VerifyPIN(candidate string) bool {
	if !a.pinRequired {
		return true
	}
	if candidate == "" {
		return false
	}
	digest := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(digest[:], a.pinDigest[:]) == 1
}

// IssueCookie creates an HMAC-SHA256 signed session cookie value encoding whether
// the session has passed the PIN gate.
func (a *Authenticator) IssueCookie(pinVerified bool) (string, error) {
	nonce := make([]byte, cookieNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate cookie nonce: %w", err)
	}

	state := "0"
	if pinVerified || !a.pinRequired {
		state = "1"
	}

	payload := cookieVersion + "." + state + "." + base64.RawURLEncoding.EncodeToString(nonce)
	sig := a.sign(payload)
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyCookie validates a signed session cookie value.
// It returns (authenticated, pinVerified).
func (a *Authenticator) VerifyCookie(cookieVal string) (authenticated bool, pinVerified bool) {
	parts := strings.Split(cookieVal, ".")
	if len(parts) != 4 {
		return false, false
	}
	version, state, nonce, sigB64 := parts[0], parts[1], parts[2], parts[3]
	if version != cookieVersion || nonce == "" || sigB64 == "" {
		return false, false
	}
	if state != "0" && state != "1" {
		return false, false
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false, false
	}

	payload := version + "." + state + "." + nonce
	expected := a.sign(payload)
	if !hmac.Equal(sig, expected) {
		return false, false
	}

	return true, state == "1" || !a.pinRequired
}

func (a *Authenticator) sign(payload string) []byte {
	mac := hmac.New(sha256.New, a.cookieSecret)
	if _, err := mac.Write([]byte(payload)); err != nil {
		panic(fmt.Sprintf("hmac write failed: %v", err))
	}
	return mac.Sum(nil)
}
