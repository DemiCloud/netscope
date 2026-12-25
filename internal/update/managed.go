package update

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// TrustedKeyHex is the release-signing ed25519 public key (64 hex digits),
// injected at link time with -X. Empty means releases are not verified by
// signature, only by checksum.
var TrustedKeyHex string

// TrustedKey returns the embedded public key, or nil when none is embedded or
// it is malformed.
func TrustedKey() ed25519.PublicKey {
	b, err := hex.DecodeString(strings.TrimSpace(TrustedKeyHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

type owner struct{ frag, manager string }

// Unix locations a package manager owns, matched as path prefixes; the
// Windows ones are matched anywhere in the path.
var (
	managedPrefixes = []owner{
		{"/usr/bin/", "the system package manager"},
		{"/usr/sbin/", "the system package manager"},
		{"/bin/", "the system package manager"},
		{"/snap/", "snap"},
		{"/nix/store/", "nix"},
		{"/opt/homebrew/", "Homebrew"},
		{"/usr/local/cellar/", "Homebrew"},
		{"/home/linuxbrew/", "Homebrew"},
	}
	managedFragments = []owner{
		{"/scoop/", "Scoop"},
		{"/chocolatey/", "Chocolatey"},
		{"/windowsapps/", "the Microsoft Store"},
	}
)

// ManagedBy names the package manager that owns the binary at exePath, or ""
// when it looks like a standalone install. Pass the symlink-resolved path
// (Homebrew links /usr/local/bin into its Cellar).
func ManagedBy(exePath string) string {
	p := strings.ToLower(strings.ReplaceAll(exePath, `\`, "/"))
	for _, o := range managedPrefixes {
		if strings.HasPrefix(p, o.frag) {
			return o.manager
		}
	}
	for _, o := range managedFragments {
		if strings.Contains(p, o.frag) {
			return o.manager
		}
	}
	return ""
}
