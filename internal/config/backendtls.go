package config

import (
	"bytes"
	"fmt"
	"net/url"

	"go.yaml.in/yaml/v3"
)

// BackendTLS says how the gateway proves itself to one tenant's backend (S-07).
type BackendTLS struct {
	Tenant     string
	Backend    *url.URL // https
	CAFile     string   // the only authorities trusted for this backend
	CertFile   string
	KeyFile    string
	ServerName string // optional: the name in the backend's certificate, if not its host
}

type fileBackendTLS struct {
	Backends []struct {
		Tenant     string `yaml:"tenant"`
		Backend    string `yaml:"backend"`
		CAFile     string `yaml:"ca_file"`
		CertFile   string `yaml:"cert_file"`
		KeyFile    string `yaml:"key_file"`
		ServerName string `yaml:"server_name"`
	} `yaml:"backends"`
}

// ParseBackendTLS reads the BACKEND_TLS_FILE. Like Parse, it returns every entry
// or an error that lists every problem.
func ParseBackendTLS(data []byte) ([]BackendTLS, error) {
	doc, err := singleDocument(data)
	if err != nil {
		return nil, err
	}
	var file fileBackendTLS
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	var p problems
	p.checkNulls(doc)
	if len(file.Backends) == 0 {
		p.add("backends: at least one entry is required")
	}
	out := make([]BackendTLS, 0, len(file.Backends))
	for i, f := range file.Backends {
		name := fmt.Sprintf("backend #%d: ", i+1)
		p.checkName(name+"tenant", f.Tenant)
		e := BackendTLS{
			Tenant: f.Tenant, Backend: p.backend(name+"backend", f.Backend),
			CAFile: f.CAFile, CertFile: f.CertFile, KeyFile: f.KeyFile, ServerName: f.ServerName,
		}
		if e.Backend != nil && e.Backend.Scheme != "https" {
			p.add("%sbackend: must be an https URL", name)
		}
		for _, file := range [][2]string{{"ca_file", f.CAFile}, {"cert_file", f.CertFile}, {"key_file", f.KeyFile}} {
			if file[1] == "" {
				p.add("%s%s: required", name, file[0])
			}
		}
		if f.ServerName != "" && !validHost(f.ServerName) {
			p.add("%sserver_name: %q is not a valid host name", name, f.ServerName)
		}
		out = append(out, e)
	}
	if err := p.err(); err != nil {
		return nil, err
	}
	return out, nil
}
