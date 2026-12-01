package main

import (
	"net"
	"net/http"
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance vérifie « jalon suite » avec le kit de la suite, contre
// un serveur HTTP local (aucun accès extérieur).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("compile l'exe")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })}
	go srv.Serve(ln)
	defer srv.Close()
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "jalon",
		Params: map[string]any{"cibles": []string{"http://" + ln.Addr().String() + "/"}, "timeout": "2s"}})
	if len(r.Results) != 1 || len(r.Results[0].Artifacts) != 4 {
		t.Fatalf("résultat : %+v", r.Results)
	}
}
