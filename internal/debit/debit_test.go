package debit

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestLoopback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan net.Addr, 1)
	go func() { _ = Peer(ctx, "127.0.0.1:0", func(a net.Addr) { addrc <- a }) }()
	addr := (<-addrc).String()
	r, err := Measure(ctx, addr, 2, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if r.UpBytes == 0 || r.DownBytes == 0 || r.UpMbps <= 0 || r.DownMbps <= 0 {
		t.Fatalf("%+v", r)
	}
	if _, err := Measure(ctx, addr, 0, time.Second); err == nil {
		t.Fatal("0 flux accepté")
	}
	if _, err := Measure(ctx, addr, 1, time.Minute); err == nil {
		t.Fatal("durée > 30 s acceptée")
	}
}

func TestRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	if _, err := Measure(context.Background(), addr, 1, 200*time.Millisecond); err == nil {
		t.Fatal("erreur attendue")
	}
}

func TestBadHeaderIgnored(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan net.Addr, 1)
	go func() { _ = Peer(ctx, "127.0.0.1:0", func(a net.Addr) { addrc <- a }) }()
	c, err := net.Dial("tcp", (<-addrc).String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 10)); n != 0 {
		t.Fatal("réponse inattendue")
	}
	_ = c.Close()
}
