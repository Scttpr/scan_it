// Package config resolves settings from, in order of precedence: command
// line flags, SCANIT_* environment variables, an optional JSON config file,
// and built-in defaults.
//
// Every flag has an environment twin: --state-dir is SCANIT_STATE_DIR. The
// config file is a flat JSON object keyed by flag name:
//
//	{
//	  "state-dir": "/var/lib/scanit-collector",
//	  "policy": "/etc/scanit/policy.json",
//	  "max-jobs": 2,
//	  "nmap-no-dns": true
//	}
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

const maxConfigBytes = 1 << 20

// EnvName returns the environment variable for a flag name.
func EnvName(flagName string) string {
	return "SCANIT_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// LoadFile reads a config file into flag-name -> value strings.
func LoadFile(path string) (map[string]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if st.Size() > maxConfigBytes {
		return nil, errors.New("config: file too large")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		switch t := v.(type) {
		case string:
			out[k] = t
		case json.Number:
			out[k] = t.String()
		case bool:
			out[k] = fmt.Sprintf("%t", t)
		case nil:
		default:
			return nil, fmt.Errorf("config: %s: key %q must be a string, number or boolean", path, k)
		}
	}
	return out, nil
}

// Parse parses args into fs and then fills every flag that was not given on
// the command line from the environment or the config file. The config file
// path comes from the flag named "config" (or SCANIT_CONFIG). known reports
// whether a key is a flag of some subcommand; a config key that is not known
// is an error, so typos do not go unnoticed.
func Parse(fs *flag.FlagSet, args []string, env func(string) string, known func(string) bool) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	var file map[string]string
	path := ""
	if f := fs.Lookup("config"); f != nil {
		path = f.Value.String()
	}
	if path == "" {
		path = env(EnvName("config"))
	}
	if path != "" {
		var err error
		file, err = LoadFile(path)
		if err != nil {
			return err
		}
		var unknown []string
		for k := range file {
			if known != nil && !known(k) {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			return fmt.Errorf("config: %s: unknown key(s): %s", path, strings.Join(unknown, ", "))
		}
	}

	var firstErr error
	fs.VisitAll(func(f *flag.Flag) {
		if set[f.Name] || f.Name == "config" || firstErr != nil {
			return
		}
		if v := env(EnvName(f.Name)); v != "" {
			if err := fs.Set(f.Name, v); err != nil {
				firstErr = fmt.Errorf("%s: %w", EnvName(f.Name), err)
			}
			return
		}
		if v, ok := file[f.Name]; ok {
			if err := fs.Set(f.Name, v); err != nil {
				firstErr = fmt.Errorf("config: key %q: %w", f.Name, err)
			}
		}
	})
	return firstErr
}
