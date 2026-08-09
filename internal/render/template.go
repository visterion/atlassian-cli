package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"text/template"
)

// ApplyTemplate renders input (a JSON document) through the Go text/template
// expression tmpl and returns the result. It is the --template half of the
// pair whose --jq half is ApplyJQ: Options.Template has existed since the
// render layer landed, but nothing could execute it, so `--template` would
// have been a flag no code reads — the recurring defect this project keeps
// finding (Task 6 review).
//
// The document is decoded into plain any values first, so a template sees
// maps, slices, strings and float64/json.Number, exactly like jq does. A
// broken template or a failing execution is returned as an error, never a
// panic.
func ApplyTemplate(input []byte, tmpl string) ([]byte, error) {
	t, err := template.New("template").Funcs(templateFuncs()).Parse(tmpl)
	if err != nil {
		return nil, fmt.Errorf("invalid template %q: %w", tmpl, err)
	}

	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber() // keep 20-digit ids and 1.50 exactly as the server sent them
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("parsing input for the template: %w", err)
	}

	var out bytes.Buffer
	if err := t.Execute(&out, v); err != nil {
		return nil, fmt.Errorf("running template %q: %w", tmpl, err)
	}
	if out.Len() > 0 && out.Bytes()[out.Len()-1] != '\n' {
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// templateFuncs are the helpers a template needs to be useful against API
// responses. They are deliberately few: this is a formatting escape hatch,
// not a second query language — that is what --jq is for.
func templateFuncs() template.FuncMap {
	return template.FuncMap{
		// json renders a value back as compact JSON, for pulling a whole
		// sub-object out of a response.
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	}
}
