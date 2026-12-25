package mailauth

import (
	"bufio"
	"bytes"
	"net/mail"

	"github.com/emersion/go-message/textproto"
)

// readHeader parses only the header block of raw.
func readHeader(raw []byte) (textproto.Header, error) {
	return textproto.ReadHeader(bufio.NewReader(bytes.NewReader(raw)))
}

// parseAddressList returns the bare addresses of an RFC 5322 address list.
func parseAddressList(v string) ([]string, error) {
	list, err := mail.ParseAddressList(v)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, a.Address)
	}
	return out, nil
}
