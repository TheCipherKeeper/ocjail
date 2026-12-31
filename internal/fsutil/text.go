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
		return errors.New("text file contains a NUL byte")
	}
	if !utf8.Valid(data) {
		return errors.New("file is not valid UTF-8 text")
	}
	return WriteFileAtomic(path, data, perm)
}
