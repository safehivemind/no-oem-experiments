// Excerpt of demos/pixel-trace/webhost/server.ts (research repository), lines 36-40 and 77-107, unchanged.
async function quote(data: Uint8Array, ctx: Context) {
  if (ctx.env.EVIDENCE_MODE === "local-test") return { status: "local-test-no-hardware", report_data_sha256: hex(await sha(data)), quote: null };
  need(ctx.env.EVIDENCE_MODE === "tdx", "EVIDENCE_MODE must be tdx or explicit local-test");
  return { status: "quote-obtained-not-independently-appraised", report_data_sha256: hex(await sha(data)), quote: await broker("GetQuote", { report_data: hex(await sha(data)) }) };
}
// ...
async function playVerdict(payload: Record<string, any>, raw: Uint8Array, ctx: Context, release: Record<string, any>) {
  const supplied = payload.play_integrity;
  need(supplied && ["not_configured", "token_obtained", "error"].includes(supplied.status), "Play Integrity status required");
  if (supplied.status !== "token_obtained") {
    need(!payload.integrity_token, "unexpected token without token_obtained status");
    return { status: supplied.status, phone_report: supplied, verified: false };
  }
  need(typeof payload.integrity_token === "string" && payload.integrity_token.length <= 100000, "invalid integrity token");
  const requestHash = Buffer.from(await sha(raw)).toString("base64url");
  need(supplied.request_hash === requestHash, "Play requestHash does not match receipt");
  if (!ctx.env.PLAY_ACCESS_TOKEN) return { status: "token-retained-not-decoded", verified: false, request_hash: requestHash };
  const r = await fetch("https://playintegrity.googleapis.com/v1/computer.teleport.tracedemo:decodeIntegrityToken", {
    method: "POST", headers: { authorization: "Bearer " + ctx.env.PLAY_ACCESS_TOKEN, "content-type": "application/json" },
    body: JSON.stringify({ integrity_token: payload.integrity_token }), signal: AbortSignal.timeout(20000),
  });
  if (!r.ok) return { status: "google-decode-error", verified: false, http_status: r.status, detail: await r.text() };
  const response = await r.json();
  const value = response.tokenPayloadExternal;
  need(value?.requestDetails?.requestHash === requestHash, "Google token requestHash mismatch");
  need(value.requestDetails.requestPackageName === "computer.teleport.tracedemo", "Google token package mismatch");
  const timestamp = Number(value.requestDetails.timestampMillis);
  need(Number.isFinite(timestamp) && Math.abs(Date.now() - timestamp) < 300000, "Google token timestamp outside policy");
  const app = value.appIntegrity;
  const releaseIdentity = app?.packageName && app?.versionCode && Array.isArray(app?.certificateSha256Digest)
    ? app.packageName === release.package_name && String(app.versionCode) === String(release.version_code) &&
      app.certificateSha256Digest.length === 1 && Buffer.from(app.certificateSha256Digest[0], "base64url").toString("hex") === release.signing_certificate_sha256
    : null;
  return { status: "decoded-bound-token", verified: true, decoded_at_claimed: new Date().toISOString(),
    release_identity_matches: releaseIdentity,
    app_recognized: value.appIntegrity?.appRecognitionVerdict === "PLAY_RECOGNIZED",
    device_integrity: value.deviceIntegrity?.deviceRecognitionVerdict ?? [], payload: value,
