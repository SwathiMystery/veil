package gen

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/model"
)

// TestIntnDistribution is the section 15 chi-square test: 10^6 draws into 10
// buckets. With 9 degrees of freedom the 99.99 percent quantile is 33.7; the
// bound of 40 keeps the test free of false alarms while still catching a
// modulo bias of a few percent (which would score in the thousands).
func TestIntnDistribution(t *testing.T) {
	const n, draws = 10, 1_000_000
	var counts [n]int
	for i := 0; i < draws; i++ {
		counts[Intn(n)]++
	}
	expected := float64(draws) / n
	chi := 0.0
	for _, c := range counts {
		d := float64(c) - expected
		chi += d * d / expected
	}
	if chi > 40 {
		t.Fatalf("chi-square %.2f too high, counts %v", chi, counts)
	}
	// A non power of two with a large partial bucket exercises rejection.
	var small [3]int
	for i := 0; i < 300_000; i++ {
		small[Intn(3)]++
	}
	for _, c := range small {
		if c < 98_000 || c > 102_000 {
			t.Fatalf("Intn(3) skewed: %v", small)
		}
	}
	if Intn(1) != 0 {
		t.Fatal("Intn(1)")
	}
}

func TestIntnPanicsOutOfRange(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Intn(0) did not panic")
		}
	}()
	Intn(0)
}

func TestWordlists(t *testing.T) {
	short, large := ShortWords(), LargeWords()
	if len(short) != ShortListSize || len(large) != LargeListSize {
		t.Fatalf("sizes %d %d", len(short), len(large))
	}
	seen := map[string]bool{}
	for _, w := range short {
		if len(w) > 5 || seen[w] {
			t.Fatalf("short list word %q", w)
		}
		seen[w] = true
	}
	seen = map[string]bool{}
	for _, w := range large {
		if w == "" || seen[w] || strings.ToLower(w) != w {
			t.Fatalf("large list word %q", w)
		}
		seen[w] = true
	}
	if short[0] != "acid" || large[0] != "abacus" {
		t.Fatalf("first words %q %q", short[0], large[0])
	}
}

func TestPasswordDefaults(t *testing.T) {
	for i := 0; i < 200; i++ {
		p, err := Password(model.PasswordOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != DefaultLength {
			t.Fatalf("len %d", len(p))
		}
		if CountClass(p, Digits) < 1 || CountClass(p, Symbols) < 1 {
			t.Fatalf("defaults need a digit and a symbol: %q", p)
		}
	}
}

func TestPasswordMinimums(t *testing.T) {
	opts := model.PasswordOptions{Length: 12, Upper: true, Lower: true, Digits: true, Symbols: true, MinDigits: 4, MinSymbols: 3}
	for i := 0; i < 500; i++ {
		p, err := Password(opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 12 || CountClass(p, Digits) < 4 || CountClass(p, Symbols) < 3 {
			t.Fatalf("minimums not met: %q", p)
		}
	}
	// Every position must be able to hold a required class: the first
	// position is a digit or symbol far less than always if shuffling works.
	first := 0
	for i := 0; i < 400; i++ {
		p, _ := Password(opts)
		if strings.IndexByte(Digits, p[0]) >= 0 {
			first++
		}
	}
	if first == 400 {
		t.Fatal("required characters are not shuffled")
	}
}

func TestPasswordClasses(t *testing.T) {
	p, err := Password(model.PasswordOptions{Length: 64, Lower: true})
	if err != nil {
		t.Fatal(err)
	}
	if CountClass(p, Lower) != 64 {
		t.Fatalf("lower only: %q", p)
	}
	p, err = Password(model.PasswordOptions{Length: 64, Digits: true, Upper: true, AvoidAmbiguous: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(p, Ambiguous) {
		t.Fatalf("ambiguous character in %q", p)
	}
	if strings.ContainsAny(p, Lower+Symbols) {
		t.Fatalf("unexpected class in %q", p)
	}
}

func TestPasswordErrors(t *testing.T) {
	bad := []model.PasswordOptions{
		{Length: 7},
		{Length: 129},
		{Length: 10, Lower: true, MinDigits: 1},
		{Length: 10, Lower: true, MinSymbols: 1},
		{Length: 10, Digits: true, Symbols: true, MinDigits: 6, MinSymbols: 5},
		{Length: 10, Digits: true, MinDigits: -1},
	}
	for i, o := range bad {
		if _, err := Password(o); !errors.Is(err, ErrOptions) {
			t.Fatalf("case %d: err = %v", i, err)
		}
	}
}

func TestPassphrase(t *testing.T) {
	p, err := Password(model.PasswordOptions{Passphrase: &model.PassphraseOptions{}})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(p, "-")
	if len(parts) != DefaultWords {
		t.Fatalf("default words: %q", p)
	}
	p, err = Passphrase(model.PassphraseOptions{Words: 4, Separator: " ", Capitalize: true, Number: true})
	if err != nil {
		t.Fatal(err)
	}
	parts = strings.Split(p, " ")
	if len(parts) != 4 {
		t.Fatalf("words: %q", p)
	}
	digits := 0
	for _, w := range parts {
		if w[0] < 'A' || w[0] > 'Z' {
			t.Fatalf("not capitalized: %q", w)
		}
		digits += CountClass(w, Digits)
	}
	if digits != 1 {
		t.Fatalf("want exactly one digit: %q", p)
	}
	if _, err := Passphrase(model.PassphraseOptions{Words: 2}); !errors.Is(err, ErrOptions) {
		t.Fatalf("words=2 err = %v", err)
	}
	if _, err := Passphrase(model.PassphraseOptions{Words: 13}); !errors.Is(err, ErrOptions) {
		t.Fatalf("words=13 err = %v", err)
	}
	if _, err := Passphrase(model.PassphraseOptions{Separator: "123456789"}); !errors.Is(err, ErrOptions) {
		t.Fatalf("separator err = %v", err)
	}
}

var usernameRe = regexp.MustCompile(`^[a-z]+[0-9]{2}$`)

func TestUsername(t *testing.T) {
	for i := 0; i < 1000; i++ {
		u := Username()
		if !usernameRe.MatchString(u) || len(u) > 12 {
			t.Fatalf("username %q", u)
		}
	}
}

// TestReservedNeverEmitted is the section 15 requirement over 10^5 draws
// spread across the four generated formats and the username generator.
func TestReservedNeverEmitted(t *testing.T) {
	formats := []string{model.AliasFormatWords, model.AliasFormatSite, model.AliasFormatChars, model.AliasFormatUUID}
	for i := 0; i < 100_000; i++ {
		var local string
		if i%5 == 4 {
			local = Username()
		} else {
			var err error
			local, err = Local(formats[i%4], "admin.example.com")
			if err != nil {
				t.Fatal(err)
			}
		}
		if IsReservedLocal(local) {
			t.Fatalf("reserved local part emitted: %q", local)
		}
		if local == "" || strings.ToLower(local) != local {
			t.Fatalf("bad local part %q", local)
		}
	}
}

func TestIsReservedLocal(t *testing.T) {
	for _, r := range Reserved {
		if !IsReservedLocal(r) || !IsReservedLocal(strings.ToUpper(r)) || !IsReservedLocal(r+"+tag") {
			t.Fatalf("%q should be reserved", r)
		}
	}
	for _, ok := range []string{"ra1", "bob", "admin2", "veil.k3x9", "acorn.tiger42"} {
		if IsReservedLocal(ok) {
			t.Fatalf("%q should not be reserved", ok)
		}
	}
	want := []string{"ra", "b", "postmaster", "abuse", "hostmaster", "webmaster", "admin", "root", "noreply", "no-reply", "mailer-daemon", "dmarc", "veil"}
	if strings.Join(Reserved, ",") != strings.Join(want, ",") {
		t.Fatalf("Reserved = %v", Reserved)
	}
}

var (
	wordsRe = regexp.MustCompile(`^[a-z-]+\.[a-z-]+[0-9]{2}$`)
	siteRe  = regexp.MustCompile(`^[a-z0-9]{1,20}\.[a-z0-9]{4}$`)
	charsRe = regexp.MustCompile(`^[a-z0-9]{12}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

func TestLocalFormats(t *testing.T) {
	for i := 0; i < 200; i++ {
		w, _ := Local(model.AliasFormatWords, "")
		s, _ := Local(model.AliasFormatSite, "https://accounts.google.com/signin")
		c, _ := Local(model.AliasFormatChars, "")
		u, _ := Local(model.AliasFormatUUID, "")
		if !wordsRe.MatchString(w) {
			t.Fatalf("words %q", w)
		}
		if !siteRe.MatchString(s) || !strings.HasPrefix(s, "google.") {
			t.Fatalf("site %q", s)
		}
		if !charsRe.MatchString(c) {
			t.Fatalf("chars %q", c)
		}
		if !uuidRe.MatchString(u) {
			t.Fatalf("uuid %q", u)
		}
	}
	if _, err := Local(model.AliasFormatCustom, ""); !errors.Is(err, ErrOptions) {
		t.Fatalf("custom err = %v", err)
	}
	if _, err := Local("nope", ""); !errors.Is(err, ErrOptions) {
		t.Fatalf("unknown err = %v", err)
	}
}

func TestSiteLabel(t *testing.T) {
	cases := map[string]string{
		"https://accounts.google.com/signin?x=1": "google",
		"shop.example.co.uk":                     "example",
		"GitHub":                                 "github",
		"www.my-shop.com":                        "myshop",
		"user@mail.example.org:8443":             "example",
		"foo.github.io":                          "foo",
		"192.168.1.10":                           "192168110",
		"localhost":                              "localhost",
		"!!!":                                    "",
		"":                                       "",
		"averyveryverylongsitelabelindeed.com":   "averyveryverylongsit",
		"[2001:db8::1]:443":                      "2001db81",
	}
	for in, want := range cases {
		if got := SiteLabel(in); got != want {
			t.Errorf("SiteLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if s := LocalSite("!!!"); !strings.HasPrefix(s, "site.") {
		t.Fatalf("empty label fallback: %q", s)
	}
}

func TestChars(t *testing.T) {
	if Chars("abc", 0) != "" || Chars("", 5) != "" {
		t.Fatal("empty cases")
	}
	s := Chars("ab", 1000)
	if CountClass(s, "a") == 0 || CountClass(s, "b") == 0 || CountClass(s, "ab") != 1000 {
		t.Fatalf("Chars = %q", s[:20])
	}
}
