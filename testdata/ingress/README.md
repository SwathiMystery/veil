# testdata/ingress

Fixtures for the SMTP and Cloudflare ingress tests.

- `simple.eml`: a small CRLF message from `jane@store.example` to
  `shop.k7q2@alias.example` with a fake DKIM-Signature header. Used as the
  DATA body in the SMTP tests and as the request body in the Cloudflare tests.
- `worker_request.json`: the headers the Email Worker sends with that body
  when `VEIL_SECRET` is `test-secret` and the timestamp is `1798362900`.
  `x-veil-sig` is hex HMAC-SHA256(secret, ts + "\n" + from + "\n" + to + "\n" +
  sha256hex(body)). The Go test recomputes it and fails when the fixture drifts.
