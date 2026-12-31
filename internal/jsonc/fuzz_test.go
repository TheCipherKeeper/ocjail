package jsonc

import (
	"encoding/json"
	"testing"
)

// FuzzToJSON checks that arbitrary input never panics and that every accepted
// document is valid strict JSON. Seed cases also run during a normal `go test`.
func FuzzToJSON(f *testing.F) {
	f.Add([]byte(`{"a": 1}`))
	f.Add([]byte("{\n // comment\n \"url\": \"https://x/y//z\",\n \"arr\": [1,2,],\n}"))
	f.Add([]byte("{\"s\": \"a\\\"//b\", /* block */ \"n\": null}"))
	f.Add([]byte("\uFEFF{\"ok\": true} // eof"))
	f.Add([]byte(`{"bad":`))
	f.Add([]byte("/* unterminated"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		raw, err := ToJSON(data)
		if err != nil {
			return
		}
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatalf("ToJSON accepted invalid JSON output %q: %v", raw, err)
		}
	})
}
