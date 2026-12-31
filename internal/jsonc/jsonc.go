// Package jsonc converts JSON with comments (JSONC), as used by OpenCode
// config files, into strict JSON suitable for encoding/json.
package jsonc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ToJSON strips // and /* */ comments and trailing commas outside strings,
// validates the result and returns compact JSON-compatible bytes.
func ToJSON(data []byte) ([]byte, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	withoutComments, err := stripComments(data)
	if err != nil {
		return nil, err
	}
	cleaned := stripTrailingCommas(withoutComments)
	var probe any
	if err := json.Unmarshal(cleaned, &probe); err != nil {
		return nil, fmt.Errorf("некорректный JSONC: %w", err)
	}
	return cleaned, nil
}

func stripComments(data []byte) ([]byte, error) {
	out := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(data) {
			switch data[i+1] {
			case '/':
				i += 2
				for ; i < len(data) && data[i] != '\n'; i++ {
				}
				if i < len(data) {
					out = append(out, '\n')
				}
				continue
			case '*':
				i += 2
				closed := false
				for ; i < len(data); i++ {
					if data[i] == '*' && i+1 < len(data) && data[i+1] == '/' {
						i++
						closed = true
						break
					}
					if data[i] == '\n' {
						out = append(out, '\n')
					}
				}
				if !closed {
					return nil, errors.New("некорректный JSONC: незакрытый блочный комментарий")
				}
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func stripTrailingCommas(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(data) && isJSONSpace(data[j]) {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
