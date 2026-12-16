package main

import (
	"net"
	"os"
	"strconv"
	"testing"
)

func TestListenMultiplexerUsesPassedFD(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := &runtimeState{port: 1, listenFD: int(f.Fd())}
	if err := s.listenMultiplexer(); err != nil {
		t.Fatalf("fd handover: %v", err)
	}
	if s.tcpLn == nil {
		t.Fatal("no listener after handover")
	}
	s.tcpLn.Close()
}

func TestListenMultiplexerBadFDsFailsClosed(t *testing.T) {
	s := &runtimeState{port: 0, listenFD: 9999}
	if err := s.listenMultiplexer(); err == nil {
		t.Fatal("bad fd accepted (would self-bind and fake success)")
	}
}

func TestListenFDEnvCapture(t *testing.T) {
	t.Setenv("DRIFTLINE_LISTEN_FD", "7")
	s := &runtimeState{baseDir: tempDirRetry(t)}
	_ = s.initConfig()
	if s.listenFD != 7 {
		t.Fatalf("listenFD=%d want 7", s.listenFD)
	}
	if os.Getenv("DRIFTLINE_LISTEN_FD") != "" {
		t.Fatal("fd env not scrubbed after capture")
	}
	_ = strconv.Itoa
}
