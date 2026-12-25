package dns

import (
	"net"
	"strings"
)

// Relay is one SMTP relay provider and the SPF include its documentation
// asks domain owners to publish.
type Relay struct {
	// Name is the provider key shown in the UI (lowercase).
	Name string
	// Include is the SPF include target (without "include:").
	Include string
	// Hosts are SMTP host suffixes that identify the provider from the
	// relay_host setting.
	Hosts []string
}

// relays is the per-provider lookup table of section 7.4. SES uses one
// include for every region; every region's SMTP endpoint matches the
// amazonaws.com suffix.
var relays = []Relay{
	{Name: "postmark", Include: "spf.mtasv.net", Hosts: []string{"smtp.postmarkapp.com", "smtp-broadcasts.postmarkapp.com"}},
	{Name: "ses", Include: "amazonses.com", Hosts: []string{".amazonaws.com"}},
	{Name: "mailgun", Include: "mailgun.org", Hosts: []string{".mailgun.org"}},
	{Name: "fastmail", Include: "spf.messagingengine.com", Hosts: []string{".fastmail.com", ".messagingengine.com"}},
	{Name: "gmail", Include: "_spf.google.com", Hosts: []string{"smtp.gmail.com", "smtp-relay.gmail.com", ".google.com"}},
	{Name: "resend", Include: "amazonses.com", Hosts: []string{".resend.com"}},
	{Name: "brevo", Include: "spf.brevo.com", Hosts: []string{".brevo.com", ".sendinblue.com"}},
	{Name: "sendgrid", Include: "sendgrid.net", Hosts: []string{".sendgrid.net"}},
	{Name: "mailjet", Include: "spf.mailjet.com", Hosts: []string{".mailjet.com"}},
	{Name: "sparkpost", Include: "_spf.sparkpostmail.com", Hosts: []string{".sparkpostmail.com"}},
	{Name: "outlook", Include: "spf.protection.outlook.com", Hosts: []string{"smtp.office365.com", "smtp-mail.outlook.com"}},
	{Name: "zoho", Include: "zohomail.com", Hosts: []string{".zoho.com", ".zoho.eu", ".zoho.in", ".zohomail.com"}},
	{Name: "icloud", Include: "icloud.com", Hosts: []string{"smtp.mail.me.com"}},
}

// Relays returns a copy of the provider table, in display order.
func Relays() []Relay {
	out := make([]Relay, len(relays))
	copy(out, relays)
	return out
}

// RelayInclude resolves the SPF include for a relay. override, when not
// empty, is the user's free-text value and wins; it may be given as
// "include:host", "host" or a provider name from the table. Otherwise the
// relay host (host or host:port) is matched against the table by suffix.
// It returns the include target and the provider name ("custom" for an
// override that is not a known provider, "" when nothing matched).
func RelayInclude(relayHost, override string) (include, provider string) {
	if o := strings.TrimSpace(override); o != "" {
		o = strings.TrimPrefix(strings.ToLower(o), "include:")
		for _, r := range relays {
			if r.Name == o {
				return r.Include, r.Name
			}
		}
		return o, "custom"
	}
	host := strings.ToLower(strings.TrimSpace(relayHost))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", ""
	}
	for _, r := range relays {
		for _, h := range r.Hosts {
			if strings.HasPrefix(h, ".") {
				if host == h[1:] || strings.HasSuffix(host, h) {
					return r.Include, r.Name
				}
			} else if host == h {
				return r.Include, r.Name
			}
		}
	}
	return "", ""
}
