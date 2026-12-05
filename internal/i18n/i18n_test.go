package i18n

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var placeholder = regexp.MustCompile(`\{[0-9]+\}`)

// Même nom de test qu'Arpent et Aplomb : une traduction manquante, vide ou
// dont les variables diffèrent fait échouer la CI.
func TestEmbeddedCatalogsAreComplete(t *testing.T) {
	b, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Languages(); !slices.Equal(got, []string{"de", "en", "fr", "nl"}) {
		t.Fatalf("langues = %v", got)
	}
	fr, en, nl, de := b.Keys("fr"), b.Keys("en"), b.Keys("nl"), b.Keys("de")
	if !slices.Equal(fr, en) || !slices.Equal(fr, nl) || !slices.Equal(fr, de) {
		t.Errorf("clés différentes : %d en FR, %d en EN, %d en NL, %d en DE", len(fr), len(en), len(nl), len(de))
	}
	for _, k := range fr {
		vf, _ := b.lookup(FR, k)
		pf := placeholder.FindAllString(vf, -1)
		slices.Sort(pf)
		for _, lang := range []string{"en", "nl", "de"} {
			ve, ok := b.catalogs[lang][k]
			if !ok {
				t.Errorf("%s : absente en %s", k, lang)
				continue
			}
			if vf == "" || ve == "" {
				t.Errorf("%s : traduction vide (%s)", k, lang)
			}
			pe := placeholder.FindAllString(ve, -1)
			slices.Sort(pe)
			if !slices.Equal(pf, pe) {
				t.Errorf("%s : variables %v en FR, %v en %s", k, pf, pe, lang)
			}
			for _, s := range []string{vf, ve} {
				if strings.Contains(s, "%s") {
					t.Errorf("%s : ancien format %%s : %q", k, s)
				}
			}
		}
	}
}

func TestIn(t *testing.T) {
	if got := T(FR, "tcp.connected", "1.2.3.4", 443, "12.5"); got != "1.2.3.4 port 443 : connecté en 12.5 ms" {
		t.Errorf("FR = %q", got)
	}
	if got := T(EN, "tcp.connected", "1.2.3.4", 443, "12.5"); !strings.HasPrefix(got, "1.2.3.4 port 443: connected") {
		t.Errorf("EN = %q", got)
	}
	if got := T(FR, "clé.inconnue", "x"); got != "clé.inconnue x" {
		t.Errorf("inconnue = %q", got)
	}
	m := Msg{Key: "chg.layer_warn", Args: []string{"@col.dns"}}
	if got := m.In(EN); got != "layer DNS: new warning" {
		t.Errorf("@ = %q", got)
	}
	// Un argument qui contient « {2} » n'est pas réinterprété.
	if got := T(EN, "tcp.connected", "{2}", 443, "1"); !strings.HasPrefix(got, "{2} port 443") {
		t.Errorf("argument réinterprété : %q", got)
	}
}

func TestParseDetect(t *testing.T) {
	if l, ok := Parse("en_US.UTF-8"); !ok || l != EN {
		t.Error("en_US")
	}
	if l, ok := Parse("fr-BE"); !ok || l != FR {
		t.Error("fr-BE")
	}
	t.Setenv("JALON_LANG", "en")
	if Detect() != EN {
		t.Error("JALON_LANG")
	}
	t.Setenv("JALON_LANG", "")
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	t.Setenv("LANG", "de_DE.UTF-8")
	if Detect() != DE {
		t.Error("de → de")
	}
	t.Setenv("LANG", "es_ES.UTF-8")
	if Detect() != EN {
		t.Error("es → en")
	}
	if T(DE, "status.fail") != "Fehler" {
		t.Errorf("allemand : %q", T(DE, "status.fail"))
	}
}
