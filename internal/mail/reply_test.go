package mail

import (
	"bytes"
	"crypto"
	"strings"
	"testing"

	msgdkim "github.com/emersion/go-msgauth/dkim"

	"github.com/SwathiMystery/veil/internal/model"
)

func TestBuildReplyRebuild(t *testing.T) {
	raw := fixture(t, "reply.eml")
	out, msgID, err := BuildReply(ReplyBuildInput{
		Raw:          raw,
		FromName:     "Shop Identity",
		AliasAddress: "shop.k7q2@alias.example",
		To:           "jane@store.example",
		TokenContacts: map[string]string{
			"aaaaaaaaaaaaaaaaaaaa": "jane@store.example",
			"bbbbbbbbbbbbbbbbbbbb": "bob@store.example",
		},
		Destinations:    []string{"owner@gmail.example"},
		MessageIDDomain: "alias.example",
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := parse(t, out)
	if !strings.HasPrefix(msgID, "<") || !strings.HasSuffix(msgID, "@alias.example>") || h.Get("Message-ID") != msgID {
		t.Errorf("Message-ID = %q header %q", msgID, h.Get("Message-ID"))
	}
	// Scrubbed.
	for _, k := range []string{"Received", "DKIM-Signature", "Authentication-Results", "Return-Path", "Sender", "Reply-To", "X-Mailer", "User-Agent", "X-Originating-IP", "X-Google-DKIM-Signature", "X-Google-Smtp-Source", "X-MS-Exchange-Organization-AuthAs", "X-Veil-Loop", "Disposition-Notification-To"} {
		if h.Has(k) {
			t.Errorf("%s should be removed", k)
		}
	}
	if h.Get("From") != `"Shop Identity" <shop.k7q2@alias.example>` {
		t.Errorf("From = %q", h.Get("From"))
	}
	if h.Get("To") != "<jane@store.example>" {
		t.Errorf("To = %q", h.Get("To"))
	}
	// Cc: own reverse alias unmasked, unknown token and foreign address
	// dropped.
	if h.Get("Cc") != "<bob@store.example>" {
		t.Errorf("Cc = %q", h.Get("Cc"))
	}
	if h.Get("Subject") != "Re: Your order 4711 has shipped" || h.Get("In-Reply-To") != "<order-4711@store.example>" || h.Get("References") != "<order-4711@store.example>" {
		t.Errorf("threading headers: %q %q %q", h.Get("Subject"), h.Get("In-Reply-To"), h.Get("References"))
	}
	if h.Get("Date") != "Sat, 06 Dec 2025 09:30:00 +0000" {
		t.Errorf("Date = %q", h.Get("Date"))
	}
	p, err := ParseMessage(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Text, "veil: forwarded") || strings.Contains(p.HTML, "veil: forwarded") || strings.Contains(p.HTML, "data-veil-banner") {
		t.Error("banner survived")
	}
	for _, bad := range []string{"ra+", "owner@gmail.example", "Owner@Gmail.Example"} {
		if strings.Contains(p.Text, bad) || strings.Contains(p.HTML, bad) {
			t.Errorf("body still contains %q\n%s\n%s", bad, p.Text, p.HTML)
		}
	}
	if !strings.Contains(p.Text, "loop in bob@store.example.") || !strings.Contains(p.Text, "reach me at shop.k7q2@alias.example or shop.k7q2@alias.example.") {
		t.Errorf("text replacement wrong:\n%s", p.Text)
	}
	if !strings.Contains(p.HTML, `href="mailto:bob@store.example">bob@store.example</a>`) || !strings.Contains(p.HTML, "reach me at shop.k7q2@alias.example.") {
		t.Errorf("html replacement wrong:\n%s", p.HTML)
	}
	if !strings.Contains(p.Text, "> your order 4711 has shipped") {
		t.Error("quoted text lost")
	}
	if len(p.Attachments) != 1 || p.Attachments[0].Name != "orders.csv" || string(p.Parts[0].Data) != "id,status\n4711,shipped\n" {
		t.Errorf("attachments = %+v", p.Attachments)
	}
	if p.PGP {
		t.Error("pgp parts should be dropped")
	}
}

func TestAuthorizeReplyMatrix(t *testing.T) {
	tk := newTestKeys(t, "gmail.example", "other.example")
	dest := model.Destination{ID: "d1", Kind: "email", Address: "owner@gmail.example", VerifiedAt: 1}
	unverified := model.Destination{ID: "d2", Kind: "email", Address: "new@gmail.example"}
	alias := &model.Alias{ID: "a1", Status: model.AliasActive}
	contact := &model.Contact{ID: "c1", Status: model.ContactApproved}
	base := []string{
		"From: Owner <owner@gmail.example>",
		"To: ra+aaaaaaaaaaaaaaaaaaaa@alias.example",
		"Subject: re",
		"Date: Sat, 06 Dec 2025 09:30:00 +0000",
		"Message-ID: <r@gmail.example>",
	}
	signed := func(domain string, headers []string) []byte {
		return tk.sign(t, domain, msg(headers, "hello\n"))
	}
	good := signed("gmail.example", base)
	otherTo := append([]string{base[0], "To: ra+bbbbbbbbbbbbbbbbbbbb@alias.example"}, base[2:]...)
	ccOnly := append([]string{base[0], "To: friend@elsewhere.example", "Cc: ra+aaaaaaaaaaaaaaaaaaaa@alias.example"}, base[2:]...)
	// signedWithout signs only From, Subject and Date, leaving To and Cc
	// outside the signature.
	signedWithout := func(headers []string) []byte {
		var out bytes.Buffer
		err := msgdkim.Sign(&out, bytes.NewReader(msg(headers, "hello\n")), &msgdkim.SignOptions{
			Domain: "gmail.example", Selector: "test", Signer: tk.keys["gmail.example"], Hash: crypto.SHA256,
			HeaderCanonicalization: msgdkim.CanonicalizationRelaxed, BodyCanonicalization: msgdkim.CanonicalizationRelaxed,
			HeaderKeys: []string{"From", "Subject", "Date"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	ccSigned := func() []byte {
		var out bytes.Buffer
		err := msgdkim.Sign(&out, bytes.NewReader(msg(ccOnly, "hello\n")), &msgdkim.SignOptions{
			Domain: "gmail.example", Selector: "test", Signer: tk.keys["gmail.example"], Hash: crypto.SHA256,
			HeaderCanonicalization: msgdkim.CanonicalizationRelaxed, BodyCanonicalization: msgdkim.CanonicalizationRelaxed,
			HeaderKeys: []string{"From", "To", "Cc", "Subject", "Date"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}()

	type tc struct {
		name     string
		raw      []byte
		contact  *model.Contact
		alias    *model.Alias
		deleted  bool
		envelope string
		counters func() bool
		wantOK   bool
		wantRule int
		wantEnv  bool
	}
	cases := []tc{
		{"all pass", good, contact, alias, false, "owner@gmail.example", nil, true, 0, true},
		{"rule1 no contact", good, nil, alias, false, "owner@gmail.example", nil, false, 1, true},
		{"rule1 alias disabled", good, contact, &model.Alias{Status: model.AliasDisabled}, false, "owner@gmail.example", nil, false, 1, true},
		{"rule1 identity deleted", good, contact, alias, true, "owner@gmail.example", nil, false, 1, true},
		{"rule1 contact blocked", good, &model.Contact{Status: model.ContactBlocked}, alias, false, "owner@gmail.example", nil, false, 1, true},
		{"rule2 two from headers", signed("gmail.example", append([]string{"From: x@gmail.example"}, base...)), contact, alias, false, "owner@gmail.example", nil, false, 2, true},
		{"rule2 two mailboxes", signed("gmail.example", append([]string{"From: a@gmail.example, b@gmail.example"}, base[1:]...)), contact, alias, false, "owner@gmail.example", nil, false, 2, true},
		{"rule3 envelope not a destination", good, contact, alias, false, "stranger@gmail.example", nil, false, 3, false},
		{"rule3 envelope unverified destination", good, contact, alias, false, "new@gmail.example", nil, false, 3, false},
		{"rule3 from differs from envelope", signed("gmail.example", append([]string{"From: other@gmail.example"}, base[1:]...)), contact, alias, false, "owner@gmail.example", nil, false, 3, true},
		{"rule4 unsigned", msg(base, "hello\n"), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"rule4 signed by unaligned domain", signed("other.example", base), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"rule4 broken signature", tamper(good), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"rule4 replayed to another reverse alias", signed("gmail.example", otherTo), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"rule4 To not covered by the signature", signedWithout(base), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"rule4 recipient in Cc, Cc unsigned", signed("gmail.example", ccOnly), contact, alias, false, "owner@gmail.example", nil, false, 4, true},
		{"recipient in signed Cc", ccSigned, contact, alias, false, "owner@gmail.example", nil, true, 0, true},
		{"rule5 counters", good, contact, alias, false, "owner@gmail.example", func() bool { return false }, false, 5, true},
		{"case insensitive match", good, contact, alias, false, "Owner@GMAIL.example", nil, true, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _ := parse(t, c.raw)
			auth := tk.verifier().Verify(t.Context(), c.raw)
			got := AuthorizeReply(ReplyAuthInput{
				Contact: c.contact, Alias: c.alias, IdentityDeleted: c.deleted, FromHeaders: h.Values("From"),
				EnvelopeFrom: c.envelope, Destinations: []model.Destination{unverified, dest}, Auth: auth, CountersAllow: c.counters,
				Recipient: "ra+aaaaaaaaaaaaaaaaaaaa+jane_at_store.example@alias.example", ReverseToken: "aaaaaaaaaaaaaaaaaaaa",
				ToHeaders: h.Values("To"), CcHeaders: h.Values("Cc"),
			})
			if got.OK != c.wantOK || got.Rule != c.wantRule || got.EnvelopeMatched != c.wantEnv {
				t.Errorf("got ok=%v rule=%d env=%v reason=%q; want ok=%v rule=%d env=%v", got.OK, got.Rule, got.EnvelopeMatched, got.Reason, c.wantOK, c.wantRule, c.wantEnv)
			}
			if got.OK && (got.Destination == nil || got.Destination.ID != "d1" || got.From != "owner@gmail.example") {
				t.Errorf("destination/from not set: %+v", got)
			}
		})
	}
}

// tamper flips a body byte so the DKIM body hash fails.
func tamper(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	i := strings.LastIndex(string(out), "hello")
	out[i] = 'j'
	return out
}

func TestComposeStripsCRLF(t *testing.T) {
	out, msgID, err := Compose{
		FromName: "Shop\r\nBcc: evil@x.example", From: "shop@alias.example",
		To:      []string{"Jane <jane@store.example>", "JANE@store.example"},
		Subject: "Hello\r\nX-Injected: 1\nmore", Text: "body",
		InReplyTo: "<abc@x.example>\r\nX-Bad: y", References: []string{"<r1@x.example>", "r2@x.example"},
		Now: fixedNow, MessageIDDomain: "alias.example",
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	h, _ := parse(t, out)
	if h.Has("Bcc") || h.Has("X-Injected") || h.Has("X-Bad") {
		t.Errorf("injected header present:\n%s", out)
	}
	if h.Get("Subject") != "HelloX-Injected: 1more" {
		t.Errorf("Subject = %q", h.Get("Subject"))
	}
	if h.Get("To") != "<jane@store.example>" {
		t.Errorf("To = %q (duplicates must collapse)", h.Get("To"))
	}
	if h.Get("In-Reply-To") != "<abc@x.exampleX-Bad: y>" && h.Get("In-Reply-To") != "<abc@x.example>" {
		t.Errorf("In-Reply-To = %q", h.Get("In-Reply-To"))
	}
	if h.Get("References") != "<r1@x.example> <r2@x.example>" {
		t.Errorf("References = %q", h.Get("References"))
	}
	if !strings.Contains(h.Get("From"), "ShopBcc: evil@x.example") {
		t.Errorf("From = %q", h.Get("From"))
	}
	if h.Get("Message-ID") != msgID || h.Get("Date") == "" || h.Get("MIME-Version") != "1.0" {
		t.Errorf("Message-ID/Date/MIME: %q %q %q", h.Get("Message-ID"), h.Get("Date"), h.Get("MIME-Version"))
	}
	p, _ := ParseMessage(out)
	if p.Text != "body" {
		t.Errorf("text = %q", p.Text)
	}
}

func TestComposeLimitsAndParts(t *testing.T) {
	var many []string
	for i := 0; i < 11; i++ {
		many = append(many, "u"+string(rune('a'+i))+"@x.example")
	}
	if _, _, err := (Compose{From: "a@alias.example", To: many, Text: "x"}).Build(); err != ErrTooManyRecipients {
		t.Errorf("11 recipients: %v", err)
	}
	if _, _, err := (Compose{From: "a@alias.example", Text: "x"}).Build(); err != ErrNoRecipients {
		t.Errorf("no recipients: %v", err)
	}
	if _, _, err := (Compose{From: "a@alias.example", To: []string{"not an address"}, Text: "x"}).Build(); err == nil {
		t.Error("bad address accepted")
	}
	out, _, err := Compose{From: "a@alias.example", To: []string{"b@x.example"}, Text: "plain", HTML: "<p>rich &amp; fine</p>",
		Attachments: []Attachment{{Name: "f.txt", ContentType: "text/plain", Data: []byte("file")}}, Now: fixedNow}.Build()
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseMessage(out)
	if err != nil {
		t.Fatal(err)
	}
	if p.Text != "plain" || p.HTML != "<p>rich &amp; fine</p>" || len(p.Attachments) != 1 || p.Attachments[0].Name != "f.txt" || string(p.Parts[0].Data) != "file" {
		t.Errorf("parsed = %+v text=%q html=%q", p.Attachments, p.Text, p.HTML)
	}
}

func TestIsLoop(t *testing.T) {
	h, _ := parse(t, fixture(t, "loop.eml"))
	if ok, why := IsLoop(h, "instance-abc", false); !ok || why != "x-veil-loop marker" {
		t.Errorf("marker: %v %q", ok, why)
	}
	if ok, _ := IsLoop(h, "other", false); ok {
		t.Error("foreign marker must not trigger")
	}
	h, _ = parse(t, fixture(t, "autosubmitted.eml"))
	if ok, _ := IsLoop(h, "x", true); !ok {
		t.Error("auto-submitted to reverse alias must drop")
	}
	if ok, _ := IsLoop(h, "x", false); ok {
		t.Error("auto-submitted to an alias is fine")
	}
	var lines []string
	for i := 0; i < 31; i++ {
		lines = append(lines, "Received: from a by b; Sat, 06 Dec 2025 09:30:00 +0000")
	}
	h, _ = parse(t, msg(append(lines, "From: a@b.example"), "x"))
	if ok, why := IsLoop(h, "x", false); !ok || why != "too many received headers" {
		t.Errorf("received: %v %q", ok, why)
	}
	h, _ = parse(t, msg(append(lines[:30], "From: a@b.example"), "x"))
	if ok, _ := IsLoop(h, "x", false); ok {
		t.Error("30 received headers are allowed")
	}
}

func TestExtractCodes(t *testing.T) {
	cases := map[string]string{
		"otp_en.eml": "739201", "otp_es.eml": "4821", "otp_fr.eml": "118833", "otp_de.eml": "90817233",
		"otp_pt.eml": "556677", "otp_it.eml": "2468", "otp_html_subject.eml": "315790",
	}
	for name, want := range cases {
		p, err := ParseMessage(fixture(t, name))
		if err != nil {
			t.Fatal(err)
		}
		subject, _ := p.Header.Subject()
		text := p.Text
		if text == "" {
			text = HTMLToText(p.HTML)
		}
		got := ExtractCodes(subject, text)
		if len(got) == 0 || got[0] != want {
			t.Errorf("%s: codes = %v want %s first (scores %+v)", name, got, want, ScoreCodes(subject, text))
		}
		for _, c := range got {
			if c == "2025" || c == "88881111" || c == "0100" || c == "2024" {
				t.Errorf("%s: noise %s extracted", name, c)
			}
		}
	}
	if got := ExtractCodes("Your invoice", "Total 1234 EUR, due 2025-12-31. Call 555-0100."); len(got) != 0 {
		t.Errorf("no keyword: %v", got)
	}
}

func TestSnippetAndHTMLToText(t *testing.T) {
	long := strings.Repeat("word ", 100)
	if s := Snippet(long, ""); len([]rune(s)) != SnippetLen {
		t.Errorf("snippet len = %d", len([]rune(s)))
	}
	if s := Snippet("", "<p>Hi <b>there</b></p><script>x()</script><p>bye &amp; more</p>"); s != "Hi there bye & more" {
		t.Errorf("html snippet = %q", s)
	}
}
