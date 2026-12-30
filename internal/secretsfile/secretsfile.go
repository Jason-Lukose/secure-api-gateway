// Package secretsfile hands a program its settings from one mounted secret. In the
// cloud each program may read exactly one secret, which holds all it needs (T-81).
package secretsfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Dir is where the files go. Terraform writes settings that point at it, and on
// Cloud Run it is in memory. Tests change it.
var Dir = "/tmp/secrets"

type content struct {
	Env   map[string]string `json:"env"`
	Files map[string]string `json:"files"`
}

// Load reads the file named by SECRETS_FILE, writes its files to Dir, and sets its
// environment variables. Without SECRETS_FILE it does nothing. Errors never quote
// the content.
func Load() error {
	path := os.Getenv("SECRETS_FILE")
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return fmt.Errorf("SECRETS_FILE: %w", err)
	}
	var c content
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return errors.New("SECRETS_FILE: not the expected JSON") // the cause could quote it
	}
	if err := writeFiles(c.Files); err != nil {
		return fmt.Errorf("SECRETS_FILE: %w", err)
	}
	for name, value := range c.Env {
		// Two sources for one setting would hide which one counts.
		if _, set := os.LookupEnv(name); set {
			return fmt.Errorf("SECRETS_FILE: %s is already set", name)
		}
		if os.Setenv(name, value) != nil {
			return errors.New("SECRETS_FILE: a variable has an unusable name or value")
		}
	}
	return nil
}

func writeFiles(files map[string]string) error {
	if len(files) == 0 {
		return nil
	}
	if err := os.Mkdir(Dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	// Lstat: someone else could have put a link or an open folder there first.
	info, err := os.Lstat(Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s is not a private folder", Dir)
	}
	root, err := os.OpenRoot(Dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for name, text := range files {
		if name == "." || name == ".." || name == "" || filepath.Base(name) != name {
			return errors.New("a file name is not plain")
		}
		if err := root.WriteFile(name, []byte(text), 0o600); err != nil {
			return err
		}
	}
	return nil
}
