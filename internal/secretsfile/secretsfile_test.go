package secretsfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, text string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRETS_FILE", path)
	old := Dir
	Dir = filepath.Join(t.TempDir(), "secrets")
	t.Cleanup(func() { Dir = old })
	return Load()
}

func TestT81_SecretsFile(t *testing.T) {
	t.Cleanup(func() { _ = os.Unsetenv("SF_TEST_VALUE") })
	if err := load(t, `{"env":{"SF_TEST_VALUE":"a=b\n"},"files":{"ca.pem":"text"}}`); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SF_TEST_VALUE") != "a=b\n" {
		t.Error("the variable is not set")
	}
	dir, _ := os.Stat(Dir)
	file, err := os.Stat(filepath.Join(Dir, "ca.pem"))
	if err != nil || dir.Mode().Perm() != 0o700 || file.Mode().Perm() != 0o600 {
		t.Errorf("%v %v %v", dir, file, err)
	}
}

func TestT81_BadSecretsFile(t *testing.T) {
	t.Setenv("SF_TEST_SET", "x")
	for name, text := range map[string]string{
		"already set":   `{"env":{"SF_TEST_SET":"hush"}}`,
		"not JSON":      `hush`,
		"unknown field": `{"hush":1}`,
		"wrong type":    `{"env":{"A":{"hush":1}}}`,
		"two documents": `{} "hush"`,
		"path":          `{"files":{"../hush":"hush"}}`,
		"absolute path": `{"files":{"/tmp/hush":"hush"}}`,
		"parent":        `{"files":{"..":"hush"}}`,
	} {
		if err := load(t, text); err == nil || strings.Contains(err.Error(), "hush") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if os.Getenv("SF_TEST_SET") != "x" {
		t.Error("an existing variable was replaced")
	}
}

func TestT81_SecretsFolderMustBePrivate(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // on purpose
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	old := Dir
	defer func() { Dir = old }()
	for _, Dir = range []string{dir, link} {
		if writeFiles(map[string]string{"a": "b"}) == nil {
			t.Errorf("%s was used", Dir)
		}
	}
}

func TestT81_NoSecretsFile(t *testing.T) {
	t.Setenv("SECRETS_FILE", "")
	if err := Load(); err != nil {
		t.Error(err)
	}
}
