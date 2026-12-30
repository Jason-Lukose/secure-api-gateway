package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// The file* types mirror the YAML. Numbers and durations are *string so that an
// omitted field (nil, gets the default) differs from an explicit "0" (an error),
// and so that we parse them ourselves and can name the field that is wrong.
type fileConfig struct {
	Listen  string       `yaml:"listen"`
	Limits  fileLimits   `yaml:"limits"`
	Tenants []fileTenant `yaml:"tenants"`
	Routes  []fileRoute  `yaml:"routes"`
}

type fileLimits struct {
	ReadHeaderTimeout *string `yaml:"read_header_timeout"`
	IdleTimeout       *string `yaml:"idle_timeout"`
	BodyIdleTimeout   *string `yaml:"body_idle_timeout"`
	MaxHeaderBytes    *string `yaml:"max_header_bytes"`
	MaxHeaderCount    *string `yaml:"max_header_count"`
	MaxConnections    *string `yaml:"max_connections"`
	MaxPerAddress     *string `yaml:"max_connections_per_address"`
}

type fileTenant struct {
	ID     string      `yaml:"id"`
	Issuer *fileIssuer `yaml:"issuer"`
}

type fileIssuer struct {
	URL               string   `yaml:"url"`
	JWKSURL           string   `yaml:"jwks_url"`
	Audience          string   `yaml:"audience"`
	Algorithms        []string `yaml:"algorithms"`
	AllowPlainJWTType bool     `yaml:"allow_plain_jwt_type"`
}

type fileRateLimit struct {
	PerMinute *string `yaml:"per_minute"`
	Burst     *string `yaml:"burst"`
}

type fileRoute struct {
	ID           string        `yaml:"id"`
	Tenant       string        `yaml:"tenant"`
	Host         string        `yaml:"host"`
	PathPrefix   string        `yaml:"path_prefix"`
	Policy       string        `yaml:"policy"`
	Scopes       []string      `yaml:"scopes"`
	RateLimit    fileRateLimit `yaml:"rate_limit"`
	RedisDown    string        `yaml:"redis_down"`
	Backend      string        `yaml:"backend"`
	HealthPath   string        `yaml:"health_path"`
	MaxBodyBytes *string       `yaml:"max_body_bytes"`
	Timeouts     fileTimeouts  `yaml:"timeouts"`
}

type fileTimeouts struct {
	Connect      *string `yaml:"connect"`
	FirstByte    *string `yaml:"first_byte"`
	ResponseIdle *string `yaml:"response_idle"`
	Total        *string `yaml:"total"`
}

// Load reads the route file at path, applies defaults and validates it.
func Load(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the config file
	if err != nil {
		return nil, fmt.Errorf("read route file: %w", err)
	}
	snap, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("route file %s: %w", path, err)
	}
	return snap, nil
}

// Parse applies defaults to data and validates it. It returns either a complete
// Snapshot or an error listing every problem found, never a partial Snapshot.
func Parse(data []byte) (*Snapshot, error) {
	doc, err := singleDocument(data)
	if err != nil {
		return nil, err
	}

	var p problems
	var file fileConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		// A TypeError (unknown field, wrong shape) leaves the rest decoded, so
		// we keep validating. Anything else is fatal.
		var typeErr *yaml.TypeError
		if !errors.As(err, &typeErr) {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		for _, msg := range typeErr.Errors {
			p.add("%s%s", routeAtLine(doc, msg), msg)
		}
	}
	p.checkNulls(doc)

	snap := p.build(file)
	if err := p.err(); err != nil {
		return nil, err
	}
	return snap, nil
}

// singleDocument returns the node tree of the only YAML document in data.
func singleDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, errors.New("file is empty")
	} else if err != nil {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("file must contain exactly one YAML document")
	}
	return &doc, nil
}

type problems []error

func (p problems) err() error { return errors.Join(p...) }

func (p *problems) add(format string, args ...any) {
	*p = append(*p, fmt.Errorf(format, args...))
}

// checkNulls rejects keys written without a value, such as "total:". The decoder
// would treat them as omitted and silently use the default.
func (p *problems) checkNulls(doc *yaml.Node) {
	var walk func(n *yaml.Node, route, field string)
	walk = func(n *yaml.Node, route, field string) {
		switch {
		case n.Kind == yaml.ScalarNode && n.Tag == "!!null":
			p.add("%s%s: line %d: has no value", route, field, n.Line)
		case n.Kind == yaml.DocumentNode:
			for _, child := range n.Content {
				walk(child, route, "document")
			}
		case n.Kind == yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				key, value := n.Content[i].Value, n.Content[i+1]
				if field == "document" && key == "routes" && value.Kind == yaml.SequenceNode {
					for j, item := range value.Content {
						walk(item, nodeRouteName(item, j), "")
					}
					continue
				}
				name := key
				if field != "" && field != "document" {
					name = field + "." + key
				}
				walk(value, route, name)
			}
		case n.Kind == yaml.SequenceNode:
			for _, child := range n.Content {
				walk(child, route, field)
			}
		}
	}
	walk(doc, "", "")
}

func routeName(id string, index int) string {
	if id == "" {
		return fmt.Sprintf("route #%d: ", index+1)
	}
	return fmt.Sprintf("route %q: ", id)
}

func nodeRouteName(n *yaml.Node, index int) string {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "id" {
			return routeName(n.Content[i+1].Value, index)
		}
	}
	return routeName("", index)
}

// routeAtLine names the route that a decoder message ("line N: ...") is about.
// It returns "" when the line is outside every route or shared by two.
func routeAtLine(doc *yaml.Node, msg string) string {
	var line int
	if _, err := fmt.Sscanf(msg, "line %d:", &line); err != nil {
		return ""
	}
	root := doc.Content[0]
	name, matches := "", 0
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "routes" {
			continue
		}
		for j, item := range root.Content[i+1].Content {
			if line >= item.Line && line <= lastLine(item) {
				name = nodeRouteName(item, j)
				matches++
			}
		}
	}
	if matches != 1 {
		return ""
	}
	return name
}

func lastLine(n *yaml.Node) int {
	last := n.Line
	for _, child := range n.Content {
		last = max(last, lastLine(child))
	}
	return last
}

// duration returns def when the field was omitted, and otherwise requires a
// positive Go duration such as "500ms" or "2s".
func (p *problems) duration(field string, value *string, def time.Duration) time.Duration {
	if value == nil {
		return def
	}
	d, err := time.ParseDuration(*value)
	if err != nil || d <= 0 {
		p.add("%s: %q must be a duration greater than zero, such as \"2s\"", field, *value)
		return def
	}
	return d
}

// number returns def when the field was omitted, and otherwise requires a
// positive whole number that fits in the given number of bits.
func (p *problems) number(field string, value *string, def int64, bits int) int64 {
	if value == nil {
		return def
	}
	n, err := strconv.ParseInt(strings.TrimSpace(*value), 10, bits)
	if err != nil || n <= 0 {
		p.add("%s: %q must be a whole number greater than zero", field, *value)
		return def
	}
	return n
}
