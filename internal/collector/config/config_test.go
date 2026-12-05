package config

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type opts struct {
	server  string
	jobs    int
	noDNS   bool
	timeout time.Duration
	cfg     string
}

func newSet(o *opts) *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.cfg, "config", "", "")
	fs.StringVar(&o.server, "server", "https://default", "")
	fs.IntVar(&o.jobs, "max-jobs", 2, "")
	fs.BoolVar(&o.noDNS, "nmap-no-dns", false, "")
	fs.DurationVar(&o.timeout, "job-timeout", time.Hour, "")
	return fs
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "collector.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func known(string) bool { return true }

func TestPrecedence(t *testing.T) {
	file := writeFile(t, `{"server": "https://from-file", "max-jobs": 7, "nmap-no-dns": true, "job-timeout": "30m"}`)
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want opts
	}{
		{"defaults", nil, nil, opts{server: "https://default", jobs: 2, timeout: time.Hour}},
		{"file", []string{"--config", file}, nil, opts{server: "https://from-file", jobs: 7, noDNS: true, timeout: 30 * time.Minute}},
		{"file named by the environment", nil, map[string]string{"SCANIT_CONFIG": file}, opts{server: "https://from-file", jobs: 7, noDNS: true, timeout: 30 * time.Minute}},
		{
			"environment beats file",
			[]string{"--config", file},
			map[string]string{"SCANIT_SERVER": "https://from-env", "SCANIT_MAX_JOBS": "9"},
			opts{server: "https://from-env", jobs: 9, noDNS: true, timeout: 30 * time.Minute},
		},
		{
			"flag beats environment and file",
			[]string{"--config", file, "--server", "https://from-flag", "--nmap-no-dns=false"},
			map[string]string{"SCANIT_SERVER": "https://from-env", "SCANIT_NMAP_NO_DNS": "true"},
			opts{server: "https://from-flag", jobs: 7, noDNS: false, timeout: 30 * time.Minute},
		},
		{"environment only", nil, map[string]string{"SCANIT_JOB_TIMEOUT": "90s", "SCANIT_NMAP_NO_DNS": "1"}, opts{server: "https://default", jobs: 2, noDNS: true, timeout: 90 * time.Second}},
	}
	for _, tt := range tests {
		var o opts
		if err := Parse(newSet(&o), tt.args, env(tt.env), known); err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		o.cfg = ""
		if o != tt.want {
			t.Errorf("%s: got %+v, want %+v", tt.name, o, tt.want)
		}
	}
}

func TestErrors(t *testing.T) {
	var o opts
	cases := map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"bad env value":     {nil, map[string]string{"SCANIT_MAX_JOBS": "many"}, "SCANIT_MAX_JOBS"},
		"bad file value":    {[]string{"--config", writeFile(t, `{"max-jobs": "many"}`)}, nil, `key "max-jobs"`},
		"nested file value": {[]string{"--config", writeFile(t, `{"server": {"url": "x"}}`)}, nil, "must be a string, number or boolean"},
		"not json":          {[]string{"--config", writeFile(t, `server = x`)}, nil, "config:"},
		"missing file":      {[]string{"--config", filepath.Join(t.TempDir(), "nope.json")}, nil, "config:"},
		"unknown flag":      {[]string{"--nope"}, nil, "not defined"},
		"positional":        {[]string{"extra"}, nil, "unexpected argument"},
	}
	for name, tc := range cases {
		err := Parse(newSet(&o), tc.args, env(tc.env), known)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
	}
	// A key no subcommand knows is a typo, not something to ignore.
	file := writeFile(t, `{"sever": "https://typo", "max-jobs": 3}`)
	err := Parse(newSet(&o), []string{"--config", file}, env(nil), func(k string) bool { return k != "sever" })
	if err == nil || !strings.Contains(err.Error(), "unknown key(s): sever") {
		t.Errorf("typo in the config file: %v", err)
	}
}

func TestEnvName(t *testing.T) {
	if got := EnvName("snmp-credentials"); got != "SCANIT_SNMP_CREDENTIALS" {
		t.Errorf("EnvName = %q", got)
	}
}
