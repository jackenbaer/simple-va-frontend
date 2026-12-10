"use strict";

const $ = (id) => document.getElementById(id);
const store = window.sessionStorage;

let cfg = null;        // settings.json
let disco = null;      // OIDC discovery document (cached)
let responderPems = [];

const REASONS = {
  0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged",
  4: "superseded", 5: "cessationOfOperation", 6: "certificateHold",
  9: "privilegeWithdrawn", 10: "aACompromise",
};

/* ====================================================================
 * helpers
 * ==================================================================== */

let toastTimer = null;
function toast(msg, ok = true) {
  const el = $("toast");
  el.textContent = msg;
  el.className = ok ? "ok" : "err";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = ""; }, ok ? 4000 : 10000);
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtDate(value) {
  if (!value) return "";
  const d = new Date(value);
  return isNaN(d) ? String(value) : d.toLocaleString();
}

// Date -> value for <input type="datetime-local" step="1"> in local time.
function toLocalInput(d) {
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
}

function decToHex(dec) {
  try {
    let h = BigInt(dec).toString(16).toUpperCase();
    if (h.length % 2) h = "0" + h;
    return h;
  } catch { return ""; }
}

function b64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomString() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}

// Payload of a JWT, for display and expiry only. The signature is verified
// by simple-va, never here.
function jwtClaims(token) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const json = new TextDecoder().decode(Uint8Array.from(atob(part), (c) => c.charCodeAt(0)));
    return JSON.parse(json);
  } catch { return null; }
}

// Runs an async handler, disables the triggering button meanwhile and
// reports errors as a toast.
function action(fn) {
  return async (ev) => {
    if (ev && ev.type === "submit") ev.preventDefault();
    const btn = ev && (ev.submitter || (ev.currentTarget instanceof HTMLButtonElement ? ev.currentTarget : null));
    if (btn) btn.disabled = true;
    try { await fn(ev); } catch (e) { toast(e.message, false); } finally { if (btn) btn.disabled = false; }
  };
}

/* ====================================================================
 * session
 * ==================================================================== */

function session() {
  const s = JSON.parse(store.getItem("session") || "null");
  if (s && s.expires_at && Date.now() > s.expires_at - 10_000) {
    clearSession();
    showLoginMessage("Your session has expired. Please sign in again.");
    return null;
  }
  return s;
}

function clearSession() { store.removeItem("session"); }

function showLoginMessage(msg) {
  $("loginMessage").textContent = msg;
  $("loginMessage").classList.toggle("hidden", !msg);
}

/* ====================================================================
 * OIDC: authorization code flow with PKCE (public client)
 * ==================================================================== */

const redirectUri = () => location.origin + location.pathname;

async function discovery() {
  if (disco) return disco;
  const issuer = cfg.oidc_issuer_url.replace(/\/+$/, "");
  const resp = await fetch(issuer + "/.well-known/openid-configuration");
  if (!resp.ok) throw new Error("OIDC discovery failed (HTTP " + resp.status + ")");
  const d = await resp.json();
  if (String(d.issuer).replace(/\/+$/, "") !== issuer) {
    throw new Error("OIDC discovery returned a different issuer: " + d.issuer);
  }
  disco = d;
  return d;
}

async function login() {
  const d = await discovery();
  const verifier = randomString();
  const state = randomString();
  const nonce = randomString();
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));

  store.setItem("oidc_pending", JSON.stringify({
    verifier, state, nonce, token_endpoint: d.token_endpoint, hash: location.hash,
  }));

  const url = new URL(d.authorization_endpoint);
  for (const [k, v] of Object.entries({
    response_type: "code",
    client_id: cfg.oidc_client_id,
    redirect_uri: redirectUri(),
    scope: cfg.oidc_scope,
    state, nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  })) url.searchParams.set(k, v);
  location.assign(url);
}

// Handles the redirect back from the provider (?code=...&state=...).
async function handleCallback() {
  const params = new URLSearchParams(location.search);
  if (!params.has("code") && !params.has("error")) return;

  // One-shot values of the login this tab started, consumed whatever happens.
  const pending = JSON.parse(store.getItem("oidc_pending") || "null");
  store.removeItem("oidc_pending");
  history.replaceState(null, "", location.pathname + (pending?.hash || ""));

  if (params.has("error")) {
    throw new Error("Sign-in failed: " + (params.get("error_description") || params.get("error")));
  }
  // Without a pending login, the code came in via a planted link (login CSRF).
  if (!pending || params.get("state") !== pending.state) {
    throw new Error("OAuth state mismatch – sign-in aborted");
  }

  const resp = await fetch(pending.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: params.get("code"),
      redirect_uri: redirectUri(),
      client_id: cfg.oidc_client_id,
      code_verifier: pending.verifier,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.access_token) {
    throw new Error("Token request failed: " + (data.error_description || data.error || "HTTP " + resp.status));
  }

  const idClaims = data.id_token ? jwtClaims(data.id_token) : null;
  if (idClaims && idClaims.nonce !== pending.nonce) throw new Error("ID token nonce mismatch – sign-in aborted");
  const atClaims = jwtClaims(data.access_token) || {};
  const who = idClaims || atClaims;

  let expiresAt = null;
  if (data.expires_in) expiresAt = Date.now() + Number(data.expires_in) * 1000;
  else if (atClaims.exp) expiresAt = atClaims.exp * 1000;

  store.setItem("session", JSON.stringify({
    access_token: data.access_token,
    id_token: data.id_token || null,
    expires_at: expiresAt,
    user: who.preferred_username || who.name || who.email || who.sub || "signed in",
  }));
  showLoginMessage("");
}

async function logout() {
  const s = JSON.parse(store.getItem("session") || "null");
  clearSession();
  if (cfg.oidc_provider_logout && s) {
    try {
      const d = await discovery();
      if (d.end_session_endpoint) {
        const url = new URL(d.end_session_endpoint);
        url.searchParams.set("client_id", cfg.oidc_client_id);
        url.searchParams.set("post_logout_redirect_uri", redirectUri());
        if (s.id_token) url.searchParams.set("id_token_hint", s.id_token);
        location.assign(url);
        return;
      }
    } catch { /* fall back to local sign-out */ }
  }
  render();
  toast("Signed out");
}

/* ====================================================================
 * simple-va API
 * ==================================================================== */

async function api(method, path, body) {
  const s = session();
  if (!s) { render(); throw new Error("Not signed in"); }

  const headers = { Authorization: "Bearer " + s.access_token };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const resp = await fetch(cfg.api_base.replace(/\/+$/, "") + "/" + cfg.api_version + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await resp.text();

  if (resp.status === 401) {
    clearSession();
    showLoginMessage("simple-va rejected your token (expired, wrong audience or missing role). Please sign in again.");
    render();
    throw new Error("Unauthorized");
  }
  if (!resp.ok) throw new Error(text.trim() || "HTTP " + resp.status);
  try { return JSON.parse(text); } catch { return text; }
}

/* ====================================================================
 * revocations
 * ==================================================================== */

let revokedRows = [];

async function loadRevoked() {
  const data = await api("GET", "/listrevokedcerts");
  revokedRows = [];
  for (const [issuer, serials] of Object.entries(data.revoked_certs || {})) {
    for (const [serial, e] of Object.entries(serials || {})) {
      const dec = e.serial_number || serial;
      revokedRows.push({ issuer, dec, hex: decToHex(dec), ...e });
    }
  }
  revokedRows.sort((a, b) => String(b.revocation_date).localeCompare(String(a.revocation_date)));
  renderRevoked();
  updateIssuerHashes();
}

function renderRevoked() {
  const q = $("revokedFilter").value.trim().toLowerCase().replace(/:/g, "");
  const rows = q
    ? revokedRows.filter((r) => r.issuer.toLowerCase().includes(q) || r.dec.includes(q) || r.hex.toLowerCase().includes(q))
    : revokedRows;

  $("revokedCount").textContent = "(" + revokedRows.length + ")";
  if (revokedRows.length === 0) {
    $("revokedList").innerHTML = "<p class='muted'>No revoked certificates.</p>";
    return;
  }
  if (rows.length === 0) {
    $("revokedList").innerHTML = "<p class='muted'>No match.</p>";
    return;
  }
  $("revokedList").innerHTML =
    "<table><thead><tr><th>Issuer key hash</th><th>Serial (hex)</th><th>Reason</th>" +
    "<th>Revoked</th><th>Cert. expires</th><th></th></tr></thead><tbody>" +
    rows.map((r, i) => {
      const reason = r.revocation_reason === "" || r.revocation_reason == null ? "0" : String(r.revocation_reason);
      return "<tr>" +
        "<td class='mono'>" + esc(r.issuer) + "</td>" +
        "<td class='mono' title='decimal: " + esc(r.dec) + "'>" + esc(r.hex || r.dec) + "</td>" +
        "<td>" + esc(REASONS[reason] || reason) + " <span class='muted'>(" + esc(reason) + ")</span></td>" +
        "<td>" + esc(fmtDate(r.revocation_date)) + "</td>" +
        "<td>" + esc(fmtDate(r.expiration_date)) + "</td>" +
        "<td><button type='button' class='link-danger' data-unrevoke='" + i + "'>Remove</button></td>" +
        "</tr>";
    }).join("") + "</tbody></table>";

  for (const btn of $("revokedList").querySelectorAll("[data-unrevoke]")) {
    btn.addEventListener("click", action(() => unrevoke(rows[Number(btn.dataset.unrevoke)])));
  }
}

async function unrevoke(r) {
  if (!confirm("Remove the revocation of serial " + (r.hex || r.dec) + "?\n\n" +
               "simple-va will then report this certificate as GOOD again.")) return;
  await api("DELETE", "/removerevokedcert", { issuer_key_hash: r.issuer, serial_number: r.dec });
  toast("Revocation removed");
  await loadRevoked();
}

async function revoke() {
  const issuer = $("revIssuerHash").value.trim().replace(/:/g, "").toLowerCase();
  const serial = $("revSerial").value.trim().replace(/:/g, "");
  const body = { issuer_key_hash: issuer, revocation_reason: $("revReason").value };
  if ($("revSerialFmt").value === "hex") body.serial_number_hex = serial; else body.serial_number = serial;
  if ($("revDate").value) body.revocation_date = new Date($("revDate").value).toISOString();
  // Never guess the expiry: a too early value would drop the revocation once
  // expired entries are pruned.
  body.expiration_date = new Date($("revExpiry").value).toISOString();

  if (!confirm("Revoke serial " + serial + " (" + REASONS[body.revocation_reason] + ")?")) return;
  await api("POST", "/addrevokedcert", body);
  toast("Certificate revoked");
  $("revokeForm").reset();
  $("revPem").value = "";
  await loadRevoked();
}

function fillFromPem() {
  const c = X509.parse($("revPem").value);
  $("revSerial").value = c.serialHex;
  $("revSerialFmt").value = "hex";
  $("revExpiry").value = toLocalInput(c.notAfter);
  if (c.authorityKeyId) $("revIssuerHash").value = c.authorityKeyId;
  toast("Read certificate " + (c.subject || c.serialHex) +
        (c.authorityKeyId ? "" : "\nNo Authority Key Identifier – please enter the issuer key hash."));
}

// Suggestions for the issuer key hash field.
function updateIssuerHashes() {
  const hashes = new Set(revokedRows.map((r) => r.issuer));
  for (const pem of responderPems) {
    try { const aki = X509.parse(pem).authorityKeyId; if (aki) hashes.add(aki); } catch { /* ignore */ }
  }
  $("issuerHashes").innerHTML = [...hashes].map((h) => "<option value='" + esc(h) + "'>").join("");
}

/* ====================================================================
 * responders
 * ==================================================================== */

async function loadResponders() {
  const data = await api("GET", "/listcerts");
  responderPems = data.certificates || [];
  updateIssuerHashes();

  if (responderPems.length === 0) {
    $("certsList").innerHTML = "<p class='muted'>No responders registered.</p>";
    return;
  }
  $("certsList").innerHTML = responderPems.map((pem, i) => {
    let info;
    try { info = X509.parse(pem); } catch (e) {
      return "<div class='cert'><p class='err'>Cannot read certificate: " + esc(e.message) + "</p>" +
             "<pre>" + esc(pem) + "</pre></div>";
    }
    const days = Math.floor((info.notAfter - Date.now()) / 86_400_000);
    const badge = days < 0 ? "<span class='badge err'>expired</span>"
      : days < 30 ? "<span class='badge warn'>expires in " + days + " days</span>"
      : "<span class='badge ok'>valid</span>";
    return "<div class='cert'><dl>" +
      "<dt>Subject</dt><dd><strong>" + esc(info.subject || "(no CN)") + "</strong>" + badge + "</dd>" +
      "<dt>Issuer</dt><dd>" + esc(info.issuer || "(no CN)") + "</dd>" +
      "<dt>Valid</dt><dd>" + esc(fmtDate(info.notBefore)) + " – " + esc(fmtDate(info.notAfter)) + "</dd>" +
      "<dt>Serial</dt><dd class='mono'>" + esc(info.serialHex) + "</dd>" +
      (info.authorityKeyId ? "<dt>Authority key ID</dt><dd class='mono'>" + esc(info.authorityKeyId) + "</dd>" : "") +
      "</dl>" +
      "<details><summary>PEM</summary><pre>" + esc(pem) + "</pre></details>" +
      "<div class='actions'>" +
      "<button type='button' class='secondary small' data-copy='" + i + "'>Copy PEM</button>" +
      "<button type='button' class='secondary small' data-remove='" + i + "'>Remove…</button>" +
      "</div></div>";
  }).join("");

  for (const btn of $("certsList").querySelectorAll("[data-copy]")) {
    btn.addEventListener("click", action(async () => {
      await navigator.clipboard.writeText(responderPems[Number(btn.dataset.copy)]);
      toast("PEM copied");
    }));
  }
  for (const btn of $("certsList").querySelectorAll("[data-remove]")) {
    btn.addEventListener("click", () => {
      $("rmOcsp").value = responderPems[Number(btn.dataset.remove)];
      $("rmIssuer").value = "";
      $("removeSection").scrollIntoView({ behavior: "smooth" });
      $("rmIssuer").focus({ preventScroll: true });
    });
  }
}

async function createCsr() {
  const data = await api("POST", "/createnewcsr", { common_name: $("csrCn").value.trim() });
  $("csrOut").textContent = data.csr;
  $("csrResult").classList.remove("hidden");
  toast("CSR created");
}

async function uploadCert() {
  await api("POST", "/uploadsignedcert", {
    signed_certificate: $("upSigned").value.trim(),
    issuer_certificate: $("upIssuer").value.trim(),
  });
  toast("Responder certificate uploaded");
  $("uploadForm").reset();
  await loadResponders();
}

async function removeResponder() {
  if (!confirm("Remove this OCSP responder?\n\nRequests for certificates of this issuer will no longer be answered.")) return;
  await api("DELETE", "/removeresponder", {
    ocsp_certificate: $("rmOcsp").value.trim(),
    issuer_certificate: $("rmIssuer").value.trim(),
  });
  toast("Responder removed");
  $("removeForm").reset();
  await loadResponders();
}

/* ====================================================================
 * views
 * ==================================================================== */

function currentTab() {
  return location.hash === "#responders" ? "responders" : "revocations";
}

function showTab() {
  const tab = currentTab();
  for (const a of document.querySelectorAll(".tabs a")) a.classList.toggle("active", a.dataset.tab === tab);
  $("tab-revocations").classList.toggle("hidden", tab !== "revocations");
  $("tab-responders").classList.toggle("hidden", tab !== "responders");
}

let loaded = false;

function render() {
  const s = session();
  const configured = Boolean(cfg.oidc_issuer_url && cfg.oidc_client_id);

  $("loginView").classList.toggle("hidden", Boolean(s));
  $("appView").classList.toggle("hidden", !s);
  $("userBox").classList.toggle("hidden", !s);
  $("loginBtn").classList.toggle("hidden", !configured);
  $("notConfigured").classList.toggle("hidden", configured);

  if (!s) { loaded = false; return; }

  $("userName").textContent = s.user +
    (s.expires_at ? " · session until " + new Date(s.expires_at).toLocaleTimeString() : "");
  showTab();
  if (!loaded) {
    loaded = true;
    action(loadRevoked)();
    action(loadResponders)();
  }
}

/* ====================================================================
 * init
 * ==================================================================== */

async function init() {
  const resp = await fetch("settings.json", { cache: "no-store" });
  if (!resp.ok) throw new Error("settings.json could not be loaded (HTTP " + resp.status + ")");
  cfg = {
    api_base: "",
    api_version: "v1.0.0",
    oidc_issuer_url: "",
    oidc_client_id: "",
    oidc_scope: "openid profile",
    oidc_provider_logout: true,
    ...(await resp.json()),
  };

  $("revReason").innerHTML = Object.entries(REASONS)
    .map(([code, name]) => "<option value='" + code + "'>" + code + " – " + esc(name) + "</option>").join("");

  $("loginBtn").addEventListener("click", action(login));
  $("logoutBtn").addEventListener("click", action(logout));
  $("refreshRevokedBtn").addEventListener("click", action(loadRevoked));
  $("refreshCertsBtn").addEventListener("click", action(loadResponders));
  $("revokedFilter").addEventListener("input", renderRevoked);
  $("revPemBtn").addEventListener("click", action(fillFromPem));
  $("revokeForm").addEventListener("submit", action(revoke));
  $("csrForm").addEventListener("submit", action(createCsr));
  $("uploadForm").addEventListener("submit", action(uploadCert));
  $("removeForm").addEventListener("submit", action(removeResponder));
  $("csrCopyBtn").addEventListener("click", action(async () => {
    await navigator.clipboard.writeText($("csrOut").textContent);
    toast("CSR copied");
  }));
  window.addEventListener("hashchange", showTab);

  // Sign out in time when the token expires.
  setInterval(() => { if (!$("appView").classList.contains("hidden") && !session()) render(); }, 15_000);

  try {
    await handleCallback();
  } catch (e) {
    showLoginMessage(e.message);
  }
  render();
}

init().catch((e) => toast(e.message, false));
