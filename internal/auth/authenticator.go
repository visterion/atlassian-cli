// Package auth turns a stored credential into an Authorization header.
// The interface is deliberately narrow so a future ssh-agent style broker
// becomes an additional implementation rather than a rewrite (spec §4.8).
package auth

import "net/http"

type Authenticator interface {
	Apply(*http.Request) error
	Kind() string
}
