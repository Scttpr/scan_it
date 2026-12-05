//go:build !unix

package accesslog

import "errors"

func mkfifo(string) error { return errors.New("unsupported") }
