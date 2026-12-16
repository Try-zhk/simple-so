//go:build !linux

package main

import "io"

func loadNetPluginStream(body io.Reader, want string) (netPlugin, string) {
	if _, ok := parseWantDigests(want); !ok {
		return nil, "refused"
	}
	return nil, "load"
}
