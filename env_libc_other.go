//go:build !linux

package main

// The C preamble that wraps getenv lives in the linux file, which is the only
// host this module is built for. Other platforms keep the previous behaviour
// rather than pulling cgo into a build that does not otherwise need it.

func envFromLibc(key string) (string, bool) {
	return "", false
}

func envFromLibcPresent(key string) (string, bool, bool) {
	return "", false, false
}
