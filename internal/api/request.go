package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Fields collects the parameters given via -F/--field and -f/--raw-field.
//
// The split between the two flags is gh's, not the intuitive one (spec
// §3.2, quoting the gh manual): -F/--field adds a *typed* parameter, so
// `-F maxResults=50` sends the JSON number 50, while -f/--raw-field adds a
// *string* parameter, so `-f maxResults=50` sends "50". Swapping them would
// send {"maxResults":"50"} to an endpoint that documents an integer — and
// would throw away the single reason for mirroring gh's flag set.
//
// Two suffix forms on the key are supported, again as in gh:
//
//	key[]=v     appends v to a JSON array under "key"
//	key[sub]=v  sets "sub" inside a JSON object under "key"
//
// This is not cosmetic: POST /rest/api/3/search/jql documents `fields` as
// an array of string, so a comma-joined string would be the wrong type
// (spec §3.2).
type Fields struct {
	entries []fieldEntry
}

// fieldEntry is one parsed -F/-f occurrence. The parsed form is kept
// rather than a partially built map so JSON() and Query() can each render
// it their own way, and so a conflicting use of the same key (array in one
// occurrence, scalar in another) is detectable rather than silently
// last-write-wins.
type fieldEntry struct {
	key   string // base key, without any [] or [sub] suffix
	sub   string // sub-key for the key[sub]= form, empty otherwise
	array bool   // true for the key[]= form
	value any    // already typed: string, bool, nil or json.Number
}

// AddTyped records a -F/--field occurrence: the value is interpreted as
// true, false, null or a JSON number where it parses as one, and stays a
// string otherwise.
func (f *Fields) AddTyped(kv string) error { return f.add(kv, true) }

// AddRaw records a -f/--raw-field occurrence: the value is always a string,
// even when it looks like a number or a boolean.
func (f *Fields) AddRaw(kv string) error { return f.add(kv, false) }

// Len reports how many parameters have been collected. Callers use it to
// decide the effective HTTP method: adding parameters switches the request
// to POST unless -X said otherwise, exactly as in gh (spec §3.2, §3.3).
func (f *Fields) Len() int { return len(f.entries) }

func (f *Fields) add(kv string, typed bool) error {
	i := strings.IndexByte(kv, '=')
	if i < 0 {
		return fmt.Errorf("invalid field %q: expected key=value", kv)
	}
	rawKey, rawValue := kv[:i], kv[i+1:]

	e := fieldEntry{}
	switch {
	case strings.HasSuffix(rawKey, "[]"):
		e.key = strings.TrimSuffix(rawKey, "[]")
		e.array = true
	case strings.HasSuffix(rawKey, "]") && strings.Contains(rawKey, "["):
		open := strings.IndexByte(rawKey, '[')
		e.key = rawKey[:open]
		e.sub = rawKey[open+1 : len(rawKey)-1]
		if e.sub == "" {
			return fmt.Errorf("invalid field %q: empty sub-key", kv)
		}
	default:
		e.key = rawKey
	}
	if e.key == "" {
		return fmt.Errorf("invalid field %q: empty key", kv)
	}

	if typed {
		e.value = typedValue(rawValue)
	} else {
		e.value = rawValue
	}

	// Reject a key used in two incompatible shapes rather than letting the
	// later occurrence quietly win: -F 'fields[]=a' -F 'fields=b' has no
	// meaningful merge, and guessing one would send a body the user never
	// asked for.
	for _, prev := range f.entries {
		if prev.key != e.key {
			continue
		}
		if prev.array != e.array || (prev.sub == "") != (e.sub == "") {
			return fmt.Errorf("field %q is used both as %s and as %s", e.key, shapeName(prev), shapeName(e))
		}
	}
	f.entries = append(f.entries, e)
	return nil
}

func shapeName(e fieldEntry) string {
	switch {
	case e.array:
		return "an array (key[]=)"
	case e.sub != "":
		return "an object (key[sub]=)"
	default:
		return "a scalar (key=)"
	}
}

// jsonNumber matches exactly the JSON grammar's number production. A
// looser test (strconv.ParseFloat) would accept "0x10", "Inf" and "1_0",
// none of which are valid JSON, and would then emit them unquoted into a
// request body the server cannot parse.
var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?$`)

// typedValue implements -F's typing rule: true/false/null and JSON numbers
// become their JSON counterparts, everything else stays a string. Numbers
// are kept as json.Number so the literal the user typed is transmitted
// verbatim — "1.50" must not silently become 1.5, and a 20-digit id must
// not lose precision through float64.
func typedValue(s string) any {
	switch s {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if jsonNumber.MatchString(s) {
		return json.Number(s)
	}
	return s
}

// JSON renders the collected parameters as a request body. Output is
// deterministic: encoding/json sorts map keys, and array elements keep the
// order the flags were given in, so golden tests stay stable.
func (f *Fields) JSON() ([]byte, error) {
	out := map[string]any{}
	for _, e := range f.entries {
		switch {
		case e.array:
			arr, _ := out[e.key].([]any)
			out[e.key] = append(arr, e.value)
		case e.sub != "":
			obj, _ := out[e.key].(map[string]any)
			if obj == nil {
				obj = map[string]any{}
				out[e.key] = obj
			}
			obj[e.sub] = e.value
		default:
			out[e.key] = e.value
		}
	}
	return json.Marshal(out)
}

// Query renders the collected parameters as a query string, which is what
// gh does when the method is GET. Typed values keep their literal form (a
// number stays 50, not "50").
//
// Array parameters keep their [] marker — `fields[]=a&fields[]=b`, not
// `fields=a&fields=b`. That is gh's behaviour, checked against its source
// rather than assumed (cli/cli, pkg/cmd/api/http.go, addQueryParam):
//
//	case []interface{}:
//	    for _, entry := range v {
//	        if err := addQueryParam(query, key+"[]", entry); err != nil {
//
// Nested objects deliberately do *not* follow gh, which drops the parent
// key entirely there (`page[size]=25` becomes `size=25`) under a comment
// reading "support for nested subkeys can be added here if that is ever
// necessary". Dropping the parent produces a parameter no Atlassian
// endpoint documents, so key[sub]= is kept verbatim. Recorded here because
// it is a knowing divergence, not an oversight.
func (f *Fields) Query() (url.Values, error) {
	q := url.Values{}
	for _, e := range f.entries {
		name := e.key
		switch {
		case e.array:
			name = e.key + "[]"
		case e.sub != "":
			name = e.key + "[" + e.sub + "]"
		}
		s, err := scalarString(e.value)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", e.key, err)
		}
		q.Add(name, s)
	}
	return q, nil
}

func scalarString(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "null", nil
	case string:
		return t, nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		return t.String(), nil
	default:
		return "", fmt.Errorf("unsupported value type %T", v)
	}
}
