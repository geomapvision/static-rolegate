package main

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rules maps Zitadel project roles to the path prefixes they may read.
//
// A request is allowed only when the user holds RequiredRole AND the
// normalised path starts with a prefix of Common or of one of the user's
// roles. Everything else is denied.
type Rules struct {
	RequiredRole string              `yaml:"required_role"`
	Common       []string            `yaml:"common"`
	Roles        map[string][]string `yaml:"roles"`
}

// LoadRules reads and validates a rules file.
func LoadRules(file string) (*Rules, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseRules(raw)
}

// ParseRules parses rules YAML and checks it is usable. Unknown keys are an
// error, so a typo such as "comon" cannot silently open or close a path.
func ParseRules(raw []byte) (*Rules, error) {
	var r Rules
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if r.RequiredRole == "" {
		return nil, fmt.Errorf("rules: required_role must be set")
	}
	for role, prefixes := range r.Roles {
		if role == "" {
			return nil, fmt.Errorf("rules: role names must not be empty")
		}
		for _, p := range prefixes {
			if err := validatePrefix(p); err != nil {
				return nil, fmt.Errorf("rules: role %q prefix %q: %w", role, p, err)
			}
		}
	}
	for _, p := range r.Common {
		if err := validatePrefix(p); err != nil {
			return nil, fmt.Errorf("rules: common prefix %q: %w", p, err)
		}
	}
	return &r, nil
}

// validatePrefix accepts only an exact directory prefix: "/" or a cleaned
// path ending in "/". That keeps "/admin/" from matching "/admin-x/".
func validatePrefix(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("must start with /")
	}
	if strings.Contains(p, "..") {
		return fmt.Errorf("must not contain ..")
	}
	if strings.Contains(p, "%") {
		return fmt.Errorf("must not contain %%")
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("must not contain backslash")
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("must not contain NUL")
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("must not contain //")
	}
	if p == "/" {
		return nil
	}
	if !strings.HasSuffix(p, "/") {
		return fmt.Errorf("must end with /")
	}
	if p != path.Clean(p)+"/" {
		return fmt.Errorf("must be a clean path")
	}
	return nil
}

// NormalizePath decodes and cleans a request URI path. ok=false means the
// path is not acceptable (missing, bad escape, traversal, NUL, backslash or
// a leftover percent escape) and must be denied.
func NormalizePath(uri string) (string, bool) {
	if uri == "" {
		return "", false
	}
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	dec, err := url.PathUnescape(uri)
	if err != nil || strings.ContainsRune(dec, 0) || strings.Contains(dec, "\\") {
		return "", false
	}
	if strings.Contains(dec, "%") {
		return "", false
	}
	if !strings.HasPrefix(dec, "/") {
		dec = "/" + dec
	}
	for _, seg := range strings.Split(dec, "/") {
		if seg == ".." {
			return "", false
		}
	}
	clean := path.Clean(dec)
	if strings.HasSuffix(dec, "/") && clean != "/" {
		clean += "/"
	}
	return clean, true
}

// matches reports whether p is the prefix itself or lies under it. A prefix
// "/admin/" also covers the bare "/admin" (the server redirects that).
func matches(p, prefix string) bool {
	if prefix == "/" {
		return p == "/" || p == "/index.html"
	}
	if strings.HasPrefix(p, prefix) {
		return true
	}
	return strings.HasSuffix(prefix, "/") && p == strings.TrimSuffix(prefix, "/")
}

// Decision is the outcome of one check.
type Decision struct {
	Allowed bool
	Reason  string // ok, no_required_role, path_denied, bad_path
	Role    string // the role (or "common") that allowed it
}

// Decide applies the rules to a set of roles and a request URI.
func (r *Rules) Decide(roles map[string]bool, uri string) Decision {
	if uri == "" {
		return Decision{Reason: "bad_path"}
	}
	if !roles[r.RequiredRole] {
		return Decision{Reason: "no_required_role"}
	}
	p, ok := NormalizePath(uri)
	if !ok {
		return Decision{Reason: "bad_path"}
	}
	for _, prefix := range r.Common {
		if matches(p, prefix) {
			return Decision{Allowed: true, Reason: "ok", Role: "common"}
		}
	}
	names := make([]string, 0, len(roles))
	for role := range roles {
		names = append(names, role)
	}
	sort.Strings(names)
	for _, role := range names {
		for _, prefix := range r.Roles[role] {
			if matches(p, prefix) {
				return Decision{Allowed: true, Reason: "ok", Role: role}
			}
		}
	}
	return Decision{Reason: "path_denied"}
}
