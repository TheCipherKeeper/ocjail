package jsonc

import (
	"encoding/json"
	"strings"
	"testing"
)

func decode(t *testing.T, input string) map[string]any {
	t.Helper()
	raw, err := ToJSON([]byte(input))
	if err != nil {
		t.Fatalf("ToJSON: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal result: %v\n%s", err, raw)
	}
	return out
}

func TestToJSONCommentsAndTrailingCommas(t *testing.T) {
	input := "\uFEFF{\n" +
		"  // line comment with } ] ,\n" +
		"  \"url\": \"https://example.com/a//b/*c*/\", // trailing comment\n" +
		"  \"quoted\": \"a \\\" // not a comment\",\n" +
		"  \"slash\": \"line\\\\\",\n" +
		"  /* block\n     comment */ \"list\": [1, 2, 3,],\n" +
		"  \"nested\": {\"a\": 1, /* x */ \"b\": [true, false,],},\n" +
		"}\n"
	out := decode(t, input)
	if out["url"] != "https://example.com/a//b/*c*/" {
		t.Errorf("url = %q", out["url"])
	}
	if out["quoted"] != `a " // not a comment` {
		t.Errorf("quoted = %q", out["quoted"])
	}
	if out["slash"] != `line\` {
		t.Errorf("slash = %q", out["slash"])
	}
	list, ok := out["list"].([]any)
	if !ok || len(list) != 3 {
		t.Errorf("list = %#v", out["list"])
	}
	nested, ok := out["nested"].(map[string]any)
	if !ok || nested["a"] != float64(1) {
		t.Errorf("nested = %#v", out["nested"])
	}
}

func TestToJSONPreservesCommaInStrings(t *testing.T) {
	out := decode(t, `{"s": "a,}", "t": "x,]y", "arr": [",", "}",]}`)
	if out["s"] != "a,}" || out["t"] != "x,]y" {
		t.Errorf("strings changed: %#v", out)
	}
}

func TestToJSONRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"empty":              "",
		"only-comment":       "// nothing",
		"unterminated-block": "{\"a\": 1 /* never closed",
		"unterminated-str":   "{\"a\": \"oops}",
		"bad-token":          "{not json}",
		"trailing-garbage":   "{\"a\": 1} extra",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ToJSON([]byte(input)); err == nil {
				t.Fatalf("expected error for %q", input)
			}
		})
	}
}

func TestToJSONLineCommentAtEOF(t *testing.T) {
	out := decode(t, "{\"a\": 1} // eof comment")
	if out["a"] != float64(1) {
		t.Errorf("out = %#v", out)
	}
	if strings.Contains(string(mustJSON(t)), "comment") {
		t.Fatal("unexpected")
	}
}

func mustJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := ToJSON([]byte(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
