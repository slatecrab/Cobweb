package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var weakPasswords = map[string]struct{}{
	"12345678": {}, "123456789": {}, "password": {}, "admin123": {},
	"admin888": {}, "root1234": {}, "qwertyui": {}, "nettrap1": {},
}

func ValidatePasswordStrength(pw string) error {
	if len(pw) < 8 {
		return errors.New("密码长度至少为 8 位")
	}
	if len(pw) > 72 {
		return errors.New("密码长度不能超过 72 位")
	}
	if _, weak := weakPasswords[strings.ToLower(pw)]; weak {
		return errors.New("禁止使用常见弱口令")
	}
	hasLetter := false
	hasDigit := false
	for _, r := range pw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		}
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return errors.New("密码必须同时包含字母和数字")
	}
	return nil
}

func HashPassword(pw string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func CheckPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

func RandomHex(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func SHA256Hex(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

type KeyBox struct {
	key []byte
}

func LoadOrCreateKeyBox(keyFile string) (*KeyBox, error) {
	if keyFile != "" {
		if data, err := os.ReadFile(keyFile); err == nil {
			decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
			if decErr == nil && len(decoded) == 32 {
				return &KeyBox{key: decoded}, nil
			}
		}
		if err := os.MkdirAll(filepath.Dir(keyFile), 0700); err != nil {
			return nil, fmt.Errorf("create key dir: %w", err)
		}
	}

	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	if keyFile != "" {
		encoded := base64.StdEncoding.EncodeToString(raw)
		if err := os.WriteFile(keyFile, []byte(encoded), 0600); err != nil {
			return nil, fmt.Errorf("write master key: %w", err)
		}
	}
	return &KeyBox{key: raw}, nil
}

func (kb *KeyBox) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(kb.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (kb *KeyBox) Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(kb.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, enc := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, enc, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func MaskURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		if len(rawURL) <= 12 {
			return "***"
		}
		return rawURL[:8] + "***"
	}
	q := u.Query()
	for k := range q {
		kl := strings.ToLower(k)
		if strings.Contains(kl, "token") || strings.Contains(kl, "key") || strings.Contains(kl, "sign") || strings.Contains(kl, "secret") {
			val := q.Get(k)
			if len(val) > 6 {
				q.Set(k, val[:4]+"****")
			} else {
				q.Set(k, "****")
			}
		}
	}
	u.RawQuery = q.Encode()
	parts := strings.Split(u.Path, "/")
	if len(parts) > 2 {
		last := parts[len(parts)-1]
		if len(last) > 12 {
			parts[len(parts)-1] = last[:4] + "****" + last[len(last)-4:]
			u.Path = strings.Join(parts, "/")
		}
	}
	return u.String()
}

var (
	sensitiveJSONRe = regexp.MustCompile(`(?i)"(password|passwd|pwd|pass|user_pass|secret|access_token|api_key|authorization|totp|otp)"\s*:\s*"([^"]*)"`)
	sensitiveKVRe   = regexp.MustCompile(`(?i)(password|passwd|pwd|pass|user_pass|secret|access_token|api_key|authorization|totp|otp)\s*([:=])\s*([^\s&"',;\}]+)`)
)

func RedactText(input string, maxLen int) string {
	if maxLen > 0 && len(input) > maxLen {
		input = input[:maxLen]
	}
	out := sensitiveJSONRe.ReplaceAllStringFunc(input, func(m string) string {
		sub := sensitiveJSONRe.FindStringSubmatch(m)
		if len(sub) < 3 {
			return `"[REDACTED]"`
		}
		return fmt.Sprintf(`"%s":"[REDACTED len=%d]"`, sub[1], len(sub[2]))
	})
	return sensitiveKVRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := sensitiveKVRe.FindStringSubmatch(m)
		if len(sub) < 4 {
			return "[REDACTED]"
		}
		if strings.HasPrefix(sub[3], "[REDACTED") {
			return m
		}
		return fmt.Sprintf("%s%s[REDACTED len=%d]", sub[1], sub[2], len(sub[3]))
	})
}

func RedactSecretSummary(secret string) string {
	if secret == "" {
		return "[EMPTY]"
	}
	return fmt.Sprintf("[REDACTED len=%d sha256_prefix=%s]", len(secret), SHA256Hex(secret)[:8])
}

type CertMeta struct {
	CertFile     string    `json:"cert_file"`
	KeyFile      string    `json:"key_file"`
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SerialNumber string    `json:"serial_number"`
	Fingerprint  string    `json:"fingerprint"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DaysLeft     int       `json:"days_left"`
	IsExpired    bool      `json:"is_expired"`
}

// SanitizeCSVCell guards against CSV formula injection in Excel/WPS while preserving negative numbers.
func SanitizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	first := s[0]
	if first == '=' || first == '+' || first == '@' || first == '\t' || first == '\r' {
		return "'" + s
	}
	if first == '-' && len(s) > 1 && (s[1] < '0' || s[1] > '9') {
		return "'" + s
	}
	return s
}

func CertFingerprintBytes(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func CertFingerprint(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("invalid PEM certificate")
	}
	return CertFingerprintBytes(block.Bytes), nil
}

// EnsureServerTLSCert auto-generates a 10-year ECDSA P-256 certificate for Server 50006 Probe Hub & Web HTTPS,
// returning certPath, keyPath, and its SHA-256 DER fingerprint ("sha256:<hex>") for probe pinning.
func EnsureServerTLSCert(certDir string) (string, string, string, error) {
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return "", "", "", err
	}
	certPath := filepath.Join(certDir, "server-tls.crt")
	keyPath := filepath.Join(certDir, "server-tls.key")
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if fp, fpErr := CertFingerprint(certPath); fpErr == nil {
			return certPath, keyPath, fp, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", "", err
	}

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil && !ipnet.IP.IsLoopback() {
				ips = append(ips, ipnet.IP)
			}
		}
	}
	dnsNames := []string{"cobweb-server", "localhost"}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		dnsNames = append(dnsNames, hn)
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Cobweb Security Center",
			Organization: []string{"Cobweb 蛛网安全中心"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return "", "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", "", err
	}
	return certPath, keyPath, CertFingerprintBytes(derBytes), nil
}

func EnsureSelfSignedCert(certDir, commonName string) (string, string, error) {
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return "", "", err
	}
	certPath := filepath.Join(certDir, "honeypot.crt")
	keyPath := filepath.Join(certDir, "honeypot.key")
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return certPath, keyPath, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", err
	}
	if commonName == "" {
		commonName = "internal-gateway.local"
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"System Gateway"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{commonName, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

func InspectCert(certPath, keyPath string) (*CertMeta, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	return &CertMeta{
		CertFile:     certPath,
		KeyFile:      keyPath,
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		SerialNumber: cert.SerialNumber.Text(16),
		Fingerprint:  CertFingerprintBytes(block.Bytes),
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		DaysLeft:     days,
		IsExpired:    now.After(cert.NotAfter),
	}, nil
}
