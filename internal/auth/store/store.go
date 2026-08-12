// Package store holds credentials. Only bare tokens are stored; every piece of
// metadata lives in the config file, because the Windows Credential Manager
// caps a blob at 2560 bytes (CRED_MAX_CREDENTIAL_BLOB_SIZE) and JSON overhead
// would eat into that budget (spec §2.5).
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const MaxBlobBytes = 2560

type Kind string

const (
	KindRefresh      Kind = "refresh"       // refresh token or API token
	KindAccess       Kind = "access"        // short-lived access token
	KindClientSecret Kind = "client-secret" // OAuth client secret
	// KindSiteBinding is the one entry that is not a secret: it records the
	// site host the credential next to it was issued for, so a later
	// invocation can refuse to send that credential anywhere else (spec
	// §4.5, final review C-1). It lives in the store rather than in
	// config.yml on purpose — config.yml is meant to be hand-editable
	// (§4.2), so a binding kept there would be as easy to rewrite as the
	// `site` field it is supposed to vouch for. Rewriting it needs write
	// access to the credential store, which is the same access that would
	// let an attacker read the credential outright: §4.7's honest limit,
	// not a new one.
	KindSiteBinding Kind = "site-binding"
)

var (
	ErrNotFound    = errors.New("credential not found")
	ErrTooBig      = errors.New("credential exceeds the keyring blob limit")
	ErrUnavailable = errors.New("no OS keyring available")
)

// Key names a product-scoped credential: atl:{context}:{product}:{kind}.
// This is the right shape for API tokens, where one credential really does
// belong to one product.
func Key(context, product string, kind Kind) string {
	return fmt.Sprintf("atl:%s:%s:%s", context, product, kind)
}

// OAuthMarker is the third field of an OAuth key. It can never collide with
// a product name, which is what lets one parser read both shapes.
const OAuthMarker = "oauth"

// OAuthKey names an OAuth credential: atl:{context}:oauth:{fingerprint}:{kind}.
//
// OAuth is deliberately NOT product-scoped. A 3LO grant belongs to the user
// and the app, and its scopes span Jira and Confluence together, so there is
// exactly one refresh token for all of them. Storing it per product wrote
// the same rotating token under two keys; the first rotation left the second
// key holding a deactivated token, and redeeming that outside Atlassian's
// ten-minute leeway is what Atlassian treats as a compromise and answers by
// revoking the entire grant (spec §2.1, §4.6). The lock cannot help there:
// it serialises processes, and this divergence came from two keys.
//
// The fingerprint keeps two different apps in one context apart. It is a
// hash rather than the client id itself so the key cannot carry a ':' and
// stays a bounded length whatever the id looks like.
func OAuthKey(context, fingerprint string, kind Kind) string {
	return fmt.Sprintf("atl:%s:%s:%s:%s", context, OAuthMarker, fingerprint, kind)
}

// Fingerprint reduces an OAuth client id to a short, stable, ':'-free label
// for use inside a key. It is not a secret (the client id is not one
// either), and it is truncated because it only has to separate the handful
// of apps one context could plausibly use.
func Fingerprint(clientID string) string {
	sum := sha256.Sum256([]byte(clientID))
	return hex.EncodeToString(sum[:6])
}

type Store interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
	List(prefix string) ([]string, error)
}

type Selection struct {
	Mode       string // "keyring" (default), "file", "insecure"
	Path       string // file/insecure store location
	Passphrase []byte // required for "file"
}

// Open never silently downgrades. gh falls back to plaintext when the keyring
// is unavailable and in one case even sends unauthenticated requests
// (cli/cli#10108, #8954, #13317); atl aborts and names the two ways out
// instead (spec §4.4).
func Open(sel Selection) (Store, error) {
	switch sel.Mode {
	case "", "keyring":
		s, err := openKeyring()
		if err != nil {
			return nil, fmt.Errorf("no usable OS keyring: %w\nUse --store file (with ATL_STORE_PASSPHRASE or --passphrase-file) or --store insecure to proceed deliberately", err)
		}
		return s, nil
	case "file":
		if sel.Path == "" {
			return nil, errors.New("--store file needs a file path")
		}
		if len(sel.Passphrase) == 0 {
			return nil, errors.New("--store file needs a passphrase: set ATL_STORE_PASSPHRASE or pass --passphrase-file")
		}
		return openFile(sel.Path, sel.Passphrase)
	case "insecure":
		if sel.Path == "" {
			return nil, errors.New("--store insecure needs a file path")
		}
		return openPlaintext(sel.Path)
	default:
		return nil, fmt.Errorf("unknown store mode %q", sel.Mode)
	}
}

type fake struct {
	mu sync.Mutex
	m  map[string]string
}

func NewFake() Store { return &fake{m: map[string]string{}} }

func (f *fake) Get(k string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[k]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (f *fake) Set(k, v string) error {
	if len(v) > MaxBlobBytes {
		return ErrTooBig
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[k] = v
	return nil
}

func (f *fake) Delete(k string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, k)
	return nil
}

func (f *fake) List(prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.m {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}
