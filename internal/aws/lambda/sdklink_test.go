package lambda

import (
	"os"
	"path/filepath"
	"testing"
)

// A data dir with no SDKs gets links to the default data dir's; one with its own keeps them.
func TestLinkSDKs(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	for _, n := range []string{"python", "node_modules"} {
		if err := os.MkdirAll(filepath.Join(home, ".pogi", "lambda", n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(data, "lambda", "python"), 0o755); err != nil { // its own boto3
		t.Fatal(err)
	}
	if err := linkSDKs(data); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(filepath.Join(data, "lambda", "python")); fi == nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Error("the data dir's own python SDKs were replaced")
	}
	if dst, err := os.Readlink(filepath.Join(data, "lambda", "node_modules")); err != nil || dst != filepath.Join(home, ".pogi", "lambda", "node_modules") {
		t.Errorf("node_modules link = %q, %v", dst, err)
	}
	if err := linkSDKs(data); err != nil { // a second start finds the link already there
		t.Fatal(err)
	}
}
