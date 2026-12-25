package update

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// TrustedKeyHex lists the release-signing ed25519 public keys (64 hex digits
// each, comma-separated), injected at link time with -X. A release is trusted
// when any one key verifies it, so keys can be rotated or shared between
// maintainers. Empty means releases are not verified by signature.
var TrustedKeyHex string

// TrustedKeys returns the embedded public keys. It returns nil when none is
// embedded or any entry is malformed, so a build typo fails closed.
func TrustedKeys() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, h := range strings.Split(TrustedKeyHex, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys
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
