package mail

import (
	"bytes"
	"strings"
	"testing"

	"bufio"
	"github.com/emersion/go-message/textproto"
)

func parse(t *testing.T, raw []byte) (textproto.Header, []byte) {
	t.Helper()
	h, body, err := ParseHeaders(raw)
	if err != nil {
		t.Fatal(err)
	}
	return h, body
}

func TestBuildForwardSimple(t *testing.T) {
	raw := fixture(t, "simple.eml")
	_, origBody := parse(t, raw)
	resolved := map[string]string{}
	out, err := BuildForward(ForwardInput{
		Raw:             raw,
		AliasAddress:    "shop.k7q2@alias.example",
		ReverseAlias:    "ra+aaaaaaaaaaaaaaaaaaaa@alias.example",
		SenderAddress:   "jane@store.example",
		SenderName:      "Jane Doe (security at bank.example)",
		DisplayNameMode: DisplayNameSenderAt,
		ReplyToResolver: func(address, name string) (string, error) {
			resolved[address] = name
			return "ra+cccccccccccccccccccc@alias.example", nil
		},
		AuthResults: "mx.veil.example; dkim=fail header.d=store.example; dmarc=fail header.from=store.example",
		AuthservIDs: []string{"mx.veil.example"},
		PublicHost:  "mx.veil.example",
		InstanceID:  "instance-abc",
		Source:      "smtp",
		Now:         fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, body := parse(t, out)
	if !bytes.Equal(body, origBody) {
		t.Error("body bytes changed")
	}
	// Removed.
	for _, k := range []string{"DKIM-Signature", "ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results", "Return-Path", "Sender", "X-Original-To", "X-Original-Sender", "Disposition-Notification-To", "Received-SPF"} {
		if h.Has(k) {
			t.Errorf("header %s should be removed", k)
		}
	}
	// Pre-existing Authentication-Results with our id gone, foreign one kept,
	// ours added.
	ars := h.Values("Authentication-Results")
	if len(ars) != 2 {
		t.Fatalf("Authentication-Results = %q", ars)
	}
	if !strings.HasPrefix(ars[0], "mx.veil.example; dkim=fail") || !strings.HasPrefix(ars[1], "mx.other.example") {
		t.Errorf("Authentication-Results order/content = %q", ars)
	}
	// From rewritten with the injection removed and the suffix added.
	from := h.Get("From")
	if from != `"Jane Doe (jane at store.example)" <ra+aaaaaaaaaaaaaaaaaaaa@alias.example>` {
		t.Errorf("From = %q", from)
	}
	if h.Get("Reply-To") != "<ra+cccccccccccccccccccc@alias.example>" {
		t.Errorf("Reply-To = %q", h.Get("Reply-To"))
	}
	if resolved["support@store.example"] != "Support Team" {
		t.Errorf("reply-to resolver got %v", resolved)
	}
	// Kept.
	for _, k := range []string{"Received", "Message-ID", "Date", "Subject", "List-Unsubscribe", "MIME-Version", "Content-Type", "Content-Transfer-Encoding"} {
		if !h.Has(k) {
			t.Errorf("header %s should be kept", k)
		}
	}
	if len(h.Values("Received")) != 3 {
		t.Errorf("Received count = %d", len(h.Values("Received")))
	}
	if h.Get("To") != "shop.k7q2@alias.example" {
		t.Errorf("To = %q", h.Get("To"))
	}
	// Added.
	if h.Get(HeaderAlias) != "shop.k7q2@alias.example" || h.Get(HeaderContact) != "ra+aaaaaaaaaaaaaaaaaaaa@alias.example" || h.Get(HeaderLoop) != "instance-abc" {
		t.Error("X-Veil headers missing")
	}
	first := h.Fields()
	first.Next()
	if first.Key() != "Received" || !strings.HasPrefix(first.Value(), "from smtp by mx.veil.example (veil) for <shop.k7q2@alias.example>; Sat, 06 Dec 2025 09:30:00 +0000") {
		t.Errorf("first header = %s: %s", first.Key(), first.Value())
	}
	golden(t, "simple.forward.golden", out)
}

func TestBuildForwardPlainModeAndReplyToSameAsSender(t *testing.T) {
	raw := msg([]string{
		"From: Jane <jane@store.example>",
		"Reply-To: jane@store.example",
		"To: shop@alias.example",
		"Subject: hi",
	}, "body\n")
	out, err := BuildForward(ForwardInput{Raw: raw, AliasAddress: "shop@alias.example", ReverseAlias: "ra+aaaaaaaaaaaaaaaaaaaa@alias.example",
		SenderAddress: "jane@store.example", SenderName: "Jane", DisplayNameMode: DisplayNamePlain,
		ReplyToResolver: func(string, string) (string, error) { t.Fatal("resolver must not be called"); return "", nil }, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := parse(t, out)
	if h.Has("Reply-To") {
		t.Error("Reply-To naming the sender must be removed")
	}
	if h.Get("From") != `"Jane" <ra+aaaaaaaaaaaaaaaaaaaa@alias.example>` {
		t.Errorf("From = %q", h.Get("From"))
	}
}

func TestBuildForwardNoDisplayName(t *testing.T) {
	raw := msg([]string{"From: jane@store.example", "To: shop@alias.example", "Subject: hi"}, "x")
	out, err := BuildForward(ForwardInput{Raw: raw, AliasAddress: "shop@alias.example", ReverseAlias: "ra+aaaaaaaaaaaaaaaaaaaa@alias.example",
		SenderAddress: "jane@store.example", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := parse(t, out)
	if h.Get("From") != `"jane at store.example" <ra+aaaaaaaaaaaaaaaaaaaa@alias.example>` {
		t.Errorf("From = %q", h.Get("From"))
	}
}

func TestBuildForwardMultipartBanner(t *testing.T) {
	raw := fixture(t, "multipart.eml")
	out, err := BuildForward(ForwardInput{Raw: raw, AliasAddress: "shop.k7q2@alias.example", ReverseAlias: "ra+aaaaaaaaaaaaaaaaaaaa@alias.example",
		SenderAddress: "news@cafe.example", SenderName: "Café Blü", Banner: true, PublicHost: "mx.veil.example", InstanceID: "instance-abc", Source: "cloudflare", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "Content-Transfer-Encoding: quoted-printable\r\n\r\n-- veil: forwarded for shop.k7q2@alias.example. Reply to this mail to answe=\r\nr from the alias. --\r\n\r\nGuten Morgen") {
		t.Errorf("text banner missing or misplaced:\n%s", s)
	}
	if !strings.Contains(s, "<body style=\"margin:0\">\r\n<div data-veil-banner>-- veil: forwarded for shop.k7q2@alias.example. Reply to this mail to answer from the alias. --</div>\r\n<p>Guten Morgen") {
		t.Errorf("html banner missing or misplaced:\n%s", s)
	}
	// The attachment is untouched.
	if !strings.Contains(s, "JVBERi0xLjQKJcOkw7zDtsOfCjEgMCBvYmoKPDwvVHlwZS9DYXRhbG9nPj4KZW5kb2JqCnRyYWls\r\nZXIKPDwvUm9vdCAxIDAgUj4+CiUlRU9G\r\n\r\n--outer-boundary-1--") {
		t.Error("attachment bytes changed")
	}
	// Parsing still works and the banner strips back out.
	p, err := ParseMessage(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.Text, BannerText("shop.k7q2@alias.example")) {
		t.Errorf("decoded text = %q", p.Text)
	}
	if strings.Contains(StripBannerText(p.Text), "veil: forwarded") || strings.Contains(StripBannerHTML(p.HTML), "data-veil-banner") {
		t.Error("banner not stripped")
	}
	if len(p.Attachments) != 1 || p.Attachments[0].Name != "menu.pdf" {
		t.Errorf("attachments = %+v", p.Attachments)
	}
	hh := h2(t, out)
	list, err := parseAddressList(hh.Get("From"))
	if err != nil || len(list) != 1 || list[0].Name != "Café Blü (news at cafe.example)" || list[0].Address != "ra+aaaaaaaaaaaaaaaaaaaa@alias.example" {
		t.Errorf("From = %q (%v)", hh.Get("From"), err)
	}
	golden(t, "multipart.forward.golden", out)
}

func h2(t *testing.T, raw []byte) textproto.Header {
	t.Helper()
	h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBannerWithoutBodyNoInsertIntoBase64(t *testing.T) {
	raw := msg([]string{"From: a@b.example", "Content-Type: text/plain", "Content-Transfer-Encoding: base64"}, "aGVsbG8=\n")
	h, body := parse(t, raw)
	out := InsertBanner(h, body, "x@y.example")
	if !bytes.Equal(out, body) {
		t.Error("base64 part must not be touched")
	}
}

func TestSanitizeDisplayName(t *testing.T) {
	cases := map[string]string{
		"Jane Doe":                        "Jane Doe",
		"Jane Doe (jane at bank.example)": "Jane Doe",
		"Jane (admin@bank.example) Doe":   "Jane Doe",
		"Jane [ceo at corp.example]":      "Jane",
		"Jane (Sales) Doe":                "Jane (Sales) Doe",
		"\"Quoted\" <evil@x>":             "Quoted evil@x",
		"Line\r\nInjected: yes":           "LineInjected: yes",
		strings.Repeat("a", 70):           strings.Repeat("a", 64),
		"Jane (at) store":                 "Jane store",
		"  many   spaces  ":               "many spaces",
	}
	for in, want := range cases {
		if got := SanitizeDisplayName(in); got != want {
			t.Errorf("SanitizeDisplayName(%q) = %q want %q", in, got, want)
		}
	}
}

func TestParseHeadersLimit(t *testing.T) {
	var lines []string
	for i := 0; i < 201; i++ {
		lines = append(lines, "X-H: v")
	}
	if _, _, err := ParseHeaders(msg(lines, "b")); err != ErrTooManyHeaders {
		t.Fatalf("201 lines: err = %v", err)
	}
	lines = lines[:198]
	lines = append(lines, "X-Folded: a", " continued")
	// 200 physical lines, one folded.
	if _, _, err := ParseHeaders(msg(lines, "b")); err != nil {
		t.Fatalf("200 lines: err = %v", err)
	}
	h, body, err := ParseHeaders([]byte("From: a@b.example\nSubject: lf only\n\nbody\n"))
	if err != nil || h.Get("Subject") != "lf only" || string(body) != "body\n" {
		t.Errorf("LF message: %v %q %q", err, h.Get("Subject"), body)
	}
}

func TestHashedAddress(t *testing.T) {
	a := HashedAddress("Owner@Gmail.Example")
	if len(a) != len("xxxxxx@gmail.example") || !strings.HasSuffix(a, "@gmail.example") || strings.Contains(a, "owner") {
		t.Errorf("HashedAddress = %q", a)
	}
}
