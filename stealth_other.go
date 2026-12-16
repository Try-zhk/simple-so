//go:build !linux

package main

// Non-Linux builds only exist so the package still type-checks on a developer
// workstation. The shipped artifact is linux/amd64 and linux/arm64.

func stealthBoot() {}

func scrubEnv() {}
