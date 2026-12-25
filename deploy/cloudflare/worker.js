// veil Email Worker shim (docs/SPEC.md section 7.3).
//
// Deploy with wrangler using the wrangler.toml veil prints at
// GET /v1/domains/{id}/worker. Secrets:
//   VEIL_URL       public URL of veil, no trailing slash (https://veil.example.com)
//   VEIL_SECRET    the domain's worker secret, shown once when the domain is created
//   VEIL_FALLBACK  optional Cloudflare-verified address that receives the mail when
//                  veil is unreachable. Privacy trade-off: mail that veil would have
//                  held or blocked goes there too. Leave unset unless you accept that.
export default {
  async email(msg, env) {
    const raw = new Uint8Array(await new Response(msg.raw).arrayBuffer());
    const ts = String(Math.floor(Date.now() / 1000));
    const bodyHash = hex(await crypto.subtle.digest("SHA-256", raw));
    const sig = await hmacHex(env.VEIL_SECRET, ts + "\n" + msg.from + "\n" + msg.to + "\n" + bodyHash);
    let r;
    try {
      r = await fetch(env.VEIL_URL + "/ingress/cloudflare", {
        method: "POST", body: raw,
        headers: { "content-type": "message/rfc822", "x-veil-ts": ts, "x-veil-from": msg.from,
                   "x-veil-to": msg.to, "x-veil-sig": sig } });
    } catch (e) { r = null; }
    if (r && r.ok) return;
    if (r && r.status === 550) { msg.setReject("No such address"); return; }
    if (env.VEIL_FALLBACK) { await msg.forward(env.VEIL_FALLBACK); return; }
    throw new Error("veil unreachable");   // Cloudflare refuses the message; the sending server retries
  }
};

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text)));
}
