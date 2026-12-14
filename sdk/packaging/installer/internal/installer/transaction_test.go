package installer

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func supplementaryGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group != os.Getgid() {
			return group
		}
	}
	t.Skip("the user has no group besides its primary one")
	return 0
}

func groupOf(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Gid)
}

func TestRollbackRestoresTheOwnerAndGroupOfAPreservedFile(t *testing.T) {
	group := supplementaryGroup(t)
	path := filepath.Join(t.TempDir(), "env.conf")
	if err := os.WriteFile(path, []byte("original\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, -1, group); err != nil {
		t.Fatal(err)
	}
	var transaction transaction
	if err := transaction.preserveFile(path); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(path, []byte("replaced\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if groupOf(t, path) != os.Getgid() {
		t.Fatal("the replacement kept the group, so the test proves nothing")
	}
	if err := transaction.rollback(); err != nil {
		t.Fatal(err)
	}
	assertEqual(t, string(mustRead(t, path)), "original\n")
	if groupOf(t, path) != group {
		t.Fatalf("group %d, want %d", groupOf(t, path), group)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}
