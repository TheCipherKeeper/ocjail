package errs

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorfAndIsUser(t *testing.T) {
	err := Errorf("boom %d", 42)
	if err.Error() != "boom 42" {
		t.Errorf("Error() = %q", err.Error())
	}
	if !IsUser(err) {
		t.Error("Errorf result must be user-facing")
	}
	wrapped := fmt.Errorf("context: %w", err)
	if !IsUser(wrapped) {
		t.Error("wrapped user error must still be detected")
	}
	// Direct typed error also works.
	if !IsUser(&Error{Message: "x"}) {
		t.Error("direct *Error must be user-facing")
	}
	if IsUser(errors.New("plain")) {
		t.Error("plain error must not be user-facing")
	}
	if IsUser(nil) {
		t.Error("nil must not be user-facing")
	}
	var target *Error
	if !errors.As(wrapped, &target) || target.Message != "boom 42" {
		t.Errorf("errors.As target = %+v", target)
	}
}
