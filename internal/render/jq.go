package render

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/itchyny/gojq"
)

// ApplyJQ runs the jq expression expr against input (a JSON document) and
// returns the concatenated, newline-separated JSON encoding of every value
// the expression produces — the same shape jq itself prints on stdout. A
// syntactically invalid expression or a value the query cannot iterate
// over is returned as a plain, non-panicking error.
func ApplyJQ(input []byte, expr string) ([]byte, error) {
	query, err := gojq.Parse(expr)
	if err != nil {
		return nil, fmt.Errorf("invalid jq expression %q: %w", expr, err)
	}

	var v any
	if err := json.Unmarshal(input, &v); err != nil {
		return nil, fmt.Errorf("parsing input for jq: %w", err)
	}

	var out bytes.Buffer
	iter := query.Run(v)
	for {
		res, ok := iter.Next()
		if !ok {
			break
		}
		if err, ok := res.(error); ok {
			return nil, fmt.Errorf("running jq expression %q: %w", expr, err)
		}
		encoded, err := json.Marshal(res)
		if err != nil {
			return nil, fmt.Errorf("encoding jq result: %w", err)
		}
		out.Write(encoded)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}
