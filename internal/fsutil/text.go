package fsutil

import (
	"bytes"
	"errors"
	"os"
	"unicode/utf8"
)

// WriteTextAtomic writes strictly textual data (valid UTF-8, no NUL bytes) via
// WriteFileAtomic. All persistent session files go through this helper so a
// binary payload or executable can never be stored in the sessions directory.
func WriteTextAtomic(path string, data []byte, perm os.FileMode) error {
	if bytes.IndexByte(data, 0) >= 0 {
		return errors.New("текстовый файл содержит NUL-байт")
	}
	if !utf8.Valid(data) {
		return errors.New("файл не является корректным UTF-8 текстом")
	}
	return WriteFileAtomic(path, data, perm)
}
