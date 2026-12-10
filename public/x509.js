"use strict";

/*
 * Minimal X.509 reader: just enough DER parsing to show subject, issuer,
 * serial number, validity and Authority Key Identifier of a PEM certificate.
 * Display only - simple-va validates every certificate it receives itself.
 */
const X509 = (() => {
  const OID_CN = "550403";     // 2.5.4.3 commonName
  const OID_AKI = "551d23";    // 2.5.29.35 authorityKeyIdentifier

  function pemBlocks(text) {
    return [...String(text).matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)]
      .map((m) => m[0]);
  }

  function pemToDer(pem) {
    const m = String(pem).match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
    if (!m) throw new Error("No PEM certificate found");
    const bin = atob(m[1].replace(/\s+/g, ""));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }

  function tlv(b, p) {
    if (p + 2 > b.length) throw new Error("Truncated DER");
    const tag = b[p];
    let len = b[p + 1];
    let off = p + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error("Unsupported DER length");
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[off++];
    }
    if (off + len > b.length) throw new Error("Truncated DER");
    return { tag, start: off, end: off + len };
  }

  function children(b, node) {
    const out = [];
    for (let p = node.start; p < node.end;) {
      const c = tlv(b, p);
      out.push(c);
      p = c.end;
    }
    return out;
  }

  const hex = (b, n) => Array.from(b.subarray(n.start, n.end), (x) => x.toString(16).padStart(2, "0")).join("");
  const text = (b, n) => new TextDecoder().decode(b.subarray(n.start, n.end));

  function commonName(b, name) {
    for (const rdn of children(b, name)) {
      for (const atv of children(b, rdn)) {
        const [oid, value] = children(b, atv);
        if (hex(b, oid) === OID_CN) return text(b, value);
      }
    }
    return "";
  }

  function time(b, n) {
    const s = text(b, n);
    let year, rest;
    if (n.tag === 0x17) { // UTCTime YYMMDDHHMMSSZ
      const yy = Number(s.slice(0, 2));
      year = yy < 50 ? 2000 + yy : 1900 + yy;
      rest = s.slice(2);
    } else {              // GeneralizedTime YYYYMMDDHHMMSSZ
      year = Number(s.slice(0, 4));
      rest = s.slice(4);
    }
    const f = (i) => Number(rest.slice(i, i + 2));
    return new Date(Date.UTC(year, f(0) - 1, f(2), f(4), f(6), f(8) || 0));
  }

  function authorityKeyId(b, fields) {
    const ext = fields.find((n) => n.tag === 0xa3);
    if (!ext) return "";
    const [list] = children(b, ext);
    for (const e of children(b, list)) {
      const parts = children(b, e);
      if (hex(b, parts[0]) !== OID_AKI) continue;
      const value = tlv(b, parts[parts.length - 1].start);
      for (const c of children(b, value)) {
        if (c.tag === 0x80) return hex(b, c);
      }
    }
    return "";
  }

  function parse(pem) {
    const b = pemToDer(pem);
    const [tbs] = children(b, tlv(b, 0));
    const f = children(b, tbs);
    const i = f[0].tag === 0xa0 ? 1 : 0; // optional explicit version
    const [notBefore, notAfter] = children(b, f[i + 3]);
    let serialHex = hex(b, f[i]).replace(/^(00)+(?=.)/, "");
    if (serialHex.length % 2) serialHex = "0" + serialHex;
    return {
      subject: commonName(b, f[i + 4]),
      issuer: commonName(b, f[i + 2]),
      serialHex: serialHex.toUpperCase(),
      serialDec: BigInt("0x" + serialHex).toString(),
      notBefore: time(b, notBefore),
      notAfter: time(b, notAfter),
      authorityKeyId: authorityKeyId(b, f),
    };
  }

  return { parse, pemBlocks };
})();
