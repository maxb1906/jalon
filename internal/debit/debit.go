// Package debit mesure le débit TCP entre deux postes du réseau local :
// « jalon peer » écoute sur un port explicite, « jalon throughput <hôte> »
// envoie puis reçoit pendant une durée bornée, sur plusieurs flux. Aucun
// serveur extérieur, rien n'est écrit sur disque.
package debit

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Magic identifie le protocole (8 octets).
const Magic = "JALONBW1"

// Limites.
const (
	MaxDuration  = 30 * time.Second
	MaxStreams   = 16
	DefaultPort  = 5201
	bufSize      = 128 << 10
	headerLen    = len(Magic) + 1 + 4
	IdleShutdown = 10 * time.Minute
)

// Mode d'un flux.
const (
	Upload   byte = 'U' // le client envoie
	Download byte = 'D' // le serveur envoie
)

// Peer écoute et répond aux mesures jusqu'à l'annulation du contexte ou
// IdleShutdown sans mesure (pour ne pas laisser un port ouvert par oubli).
func Peer(ctx context.Context, addr string, ready func(net.Addr)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if ready != nil {
		ready(ln.Addr())
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = ln.Close()
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > IdleShutdown {
					cancel()
				}
			}
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		last.Store(time.Now().UnixNano())
		go serve(c)
	}
}

func serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	h := make([]byte, headerLen)
	if _, err := io.ReadFull(c, h); err != nil || string(h[:len(Magic)]) != Magic {
		return
	}
	mode := h[len(Magic)]
	d := time.Duration(binary.BigEndian.Uint32(h[len(Magic)+1:])) * time.Millisecond
	if d <= 0 || d > MaxDuration {
		return
	}
	_ = c.SetDeadline(time.Now().Add(d + 5*time.Second))
	buf := make([]byte, bufSize)
	switch mode {
	case Upload:
		_, _ = io.Copy(io.Discard, c)
	case Download:
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}
}

// Result est le résultat d'une mesure.
type Result struct {
	Target    string  `json:"target"`
	Streams   int     `json:"streams"`
	Seconds   float64 `json:"seconds"`
	UpMbps    float64 `json:"up_mbps"`
	DownMbps  float64 `json:"down_mbps"`
	UpBytes   int64   `json:"up_bytes"`
	DownBytes int64   `json:"down_bytes"`
}

func header(mode byte, d time.Duration) []byte {
	h := make([]byte, headerLen)
	copy(h, Magic)
	h[len(Magic)] = mode
	binary.BigEndian.PutUint32(h[len(Magic)+1:], uint32(d/time.Millisecond))
	return h
}

// direction mesure un sens sur n flux et renvoie les octets transférés.
func direction(ctx context.Context, addr string, mode byte, n int, d time.Duration) (int64, error) {
	var total atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	dl := net.Dialer{Timeout: 5 * time.Second}
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dl.DialContext(ctx, "tcp", addr)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			if _, err := c.Write(header(mode, d)); err != nil {
				errs <- err
				return
			}
			end := time.Now().Add(d)
			_ = c.SetDeadline(end.Add(3 * time.Second))
			buf := make([]byte, bufSize)
			for time.Now().Before(end) && ctx.Err() == nil {
				var k int
				if mode == Upload {
					k, err = c.Write(buf)
				} else {
					k, err = c.Read(buf)
				}
				total.Add(int64(k))
				if err != nil {
					if !errors.Is(err, io.EOF) && total.Load() == 0 {
						errs <- err
					}
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	if total.Load() == 0 {
		if err := <-errs; err != nil {
			return 0, err
		}
		return 0, errors.New("aucune donnée transférée")
	}
	return total.Load(), nil
}

// Measure envoie puis reçoit pendant d sur n flux.
func Measure(ctx context.Context, addr string, n int, d time.Duration) (*Result, error) {
	if n < 1 || n > MaxStreams {
		return nil, errors.New("flux : 1 à 16")
	}
	if d <= 0 || d > MaxDuration {
		return nil, errors.New("durée : 1 à 30 s")
	}
	r := &Result{Target: addr, Streams: n, Seconds: d.Seconds()}
	up, err := direction(ctx, addr, Upload, n, d)
	if err != nil {
		return nil, err
	}
	down, err := direction(ctx, addr, Download, n, d)
	if err != nil {
		return nil, err
	}
	r.UpBytes, r.DownBytes = up, down
	r.UpMbps = float64(up) * 8 / d.Seconds() / 1e6
	r.DownMbps = float64(down) * 8 / d.Seconds() / 1e6
	return r, nil
}
