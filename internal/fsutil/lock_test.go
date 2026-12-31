package fsutil

import "testing"

func TestProjectLocks(t *testing.T) {
	dir := t.TempDir()
	for _, shared := range []bool{true, false} {
		first, err := TryLock(dir, "lock", shared)
		if err != nil {
			t.Fatal(err)
		}
		if f, err := TryLock(dir, "lock", false); err == nil {
			f.Close()
			t.Fatal("writer entered locked project")
		}
		second, err := TryLock(dir, "lock", true)
		if (err == nil) != shared {
			t.Fatalf("shared=%t, second reader: %v", shared, err)
		}
		if second != nil {
			second.Close()
		}
		first.Close()
	}
}
