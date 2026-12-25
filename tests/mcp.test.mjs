import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { MCP_TOOLS, MCP_REGISTRY_AUTH_RECORD, RAPIDAPI, RAPIDAPI_PROVIDER_URL, normalizeDomain } from "../src/worker.js";

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const fixtures = {
  tech: {
    success: true,
    domain: "stripe.com",
    final_url: "https://stripe.com/",
    http_status: 200,
    technology_count: 3,
    categories_detected: ["cdn_hosting", "ecommerce_payments"],
    technologies: [
      { id: "cloudflare", name: "Cloudflare", category: "cdn_hosting", confidence: "high", version: null, evidence: [] },
      { id: "stripe", name: "Stripe", category: "ecommerce_payments", confidence: "high", version: null, evidence: [] },
      { id: "aws-route53", name: "Amazon Route 53", category: "dns_provider", confidence: "high", version: null, evidence: [] },
    ],
    by_category: { cdn_hosting: ["Cloudflare"] },
    saas_signals: { uses_stripe: true, uses_cloudflare: true },
    dns: { queried: true, mx: [], ns: [] },
  },
  security: {
    success: true,
    domain: "stripe.com",
    security_score: 81,
    grade: "A",
    headers_score: 80,
    headers_grade: "A",
    security_headers: { strict_transport_security: { present: true }, content_security_policy: { present: true } },
    cookies: { count: 2 },
    cors: { misconfigured: false },
    dns: { caa: { present: true }, dnssec: { enabled: false } },
    certificate_transparency: { ct_status: "ok" },
    security_txt: { present: true },
    findings: [{ severity: "low", check: "permissions_policy", message: "Permissions-Policy header is missing." }],
    findings_summary: { critical: 0, high: 0, medium: 0, low: 3, info: 3 },
  },
  whois: {
    success: true,
    domain: "stripe.com",
    registered: true,
    source: "rdap",
    registrar: { name: "SafeNames Ltd.", iana_id: "447" },
    dates: { created_at: "1995-09-12T04:00:00.000Z", expires_at: "2027-09-11T04:00:00.000Z", days_until_expiry: 259 },
    status: ["client transfer prohibited"],
    transfer_locked: true,
    nameservers: ["ns-423.awsdns-52.com"],
    dnssec: { delegation_signed: false },
    processing_ms: 16,
  },
  brand: {
    success: true,
    domain: "stripe.com",
    company: { name: "Stripe", tagline: "Financial Infrastructure to Grow Your Revenue", description: "Payments" },
    primary_logo_url: "https://stripe.com/logo.svg",
    primary_icon_url: "https://stripe.com/icon.png",
    logos: [{ url: "https://stripe.com/logo.svg" }],
    colors: { primary: "#665EFD", palette: [{ hex: "#665EFD" }] },
    social_links: { x: "https://x.com/stripe", linkedin: "https://www.linkedin.com/company/stripe", tiktok: null },
    quality: { completeness_score: 100 },
  },
};

function mockEnv(overrides = {}) {
  const calls = [];
  const make = (binding, fixtureKey, healthPath = "/health") => ({
    async fetch(request) {
      const url = new URL(request.url);
      calls.push(binding + " " + url.pathname + url.search);
      if (url.pathname === healthPath || url.pathname === "/health" || url.pathname === "/v1/health") {
        return json({ success: true, status: "ok" });
      }
      const o = overrides[binding];
      if (typeof o === "function") return o(url, request);
      if (o === "throw") throw new Error("binding exploded");
      return json(fixtures[fixtureKey]);
    },
  });
  return {
    calls,
    env: {
      TECH_API: make("TECH_API", "tech"),
      SEC_AUDIT_API: make("SEC_AUDIT_API", "security"),
      WHOIS_API: make("WHOIS_API", "whois"),
      BRAND_API: make("BRAND_API", "brand"),
    },
  };
}

async function call(path, init = {}, env = {}) {
  return worker.fetch(new Request("https://domain-intel-mcp.minjae-nova.workers.dev" + path, init), env);
}

async function rpc(method, params, env, id = 1) {
  const res = await call(
    "/mcp",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    },
    env
  );
  const body = res.status === 202 ? null : await res.json();
  return { res, body };
}

test("GET /health returns 200 and reports all four bindings", async () => {
  const mock = mockEnv();
  const res = await call("/health", {}, mock.env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  const body = await res.json();
  assert.equal(body.status, "ok");
  assert.equal(body.service, "domain-intel-mcp");
  assert.deepEqual(body.upstreams, {
    tech_stack_detector_api: "ok",
    web_security_audit_api: "ok",
    domain_rdap_whois_api: "ok",
    brand_intel_api: "ok",
  });
  assert.equal(body.tools.length, 5);
});

test("GET /health marks unbound services", async () => {
  const res = await call("/health", {}, {});
  const body = await res.json();
  assert.equal(body.status, "ok");
  assert.equal(body.upstreams.tech_stack_detector_api, "unbound");
});

test("GET / returns landing docs with RapidAPI provider link", async () => {
  const res = await call("/");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.transport, "streamable-http");
  assert.equal(body.tools.length, 5);
  assert.equal(body.production_apis.provider_profile, RAPIDAPI_PROVIDER_URL);
  assert.equal(body.production_apis.apis.length, 4);
});

test("GET /.well-known/mcp/server-card.json describes the remote", async () => {
  const res = await call("/.well-known/mcp/server-card.json");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.name, "dev.workers.minjae-nova.domain-intel-mcp/domain-intel");
  assert.equal(body.remotes[0].url, "https://domain-intel-mcp.minjae-nova.workers.dev/mcp");
  assert.equal(body.tools.length, 5);
});

test("GET /.well-known/mcp-registry-auth serves the public key proof", async () => {
  const res = await call("/.well-known/mcp-registry-auth");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /text\/plain/);
  assert.equal(await res.text(), MCP_REGISTRY_AUTH_RECORD);
});

test("OPTIONS preflight returns CORS headers", async () => {
  const res = await call("/mcp", { method: "OPTIONS" });
  assert.equal(res.status, 204);
  assert.match(res.headers.get("access-control-allow-methods"), /POST/);
});

test("GET /mcp returns 405", async () => {
  const res = await call("/mcp");
  assert.equal(res.status, 405);
});

test("unknown path returns 404", async () => {
  const res = await call("/nope");
  assert.equal(res.status, 404);
});

test("initialize returns protocolVersion and serverInfo", async () => {
  const { res, body } = await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "0" } });
  assert.equal(res.status, 200);
  assert.equal(body.result.protocolVersion, "2025-03-26");
  assert.equal(body.result.serverInfo.name, "domain-intel-mcp");
  assert.equal(body.result.capabilities.tools.listChanged, false);
});

test("notifications/initialized returns 202", async () => {
  const res = await call("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
  });
  assert.equal(res.status, 202);
});

test("ping returns empty result", async () => {
  const { res, body } = await rpc("ping", {});
  assert.equal(res.status, 200);
  assert.deepEqual(body.result, {});
});

test("tools/list returns all 5 tools with object input schemas", async () => {
  const { res, body } = await rpc("tools/list", {});
  assert.equal(res.status, 200);
  const tools = body.result.tools;
  assert.deepEqual(tools.map((t) => t.name), [
    "detect_tech_stack",
    "audit_web_security",
    "lookup_domain_whois",
    "extract_brand_kit",
    "full_domain_dossier",
  ]);
  assert.deepEqual(tools.map((t) => t.name), MCP_TOOLS.map((t) => t.name));
  for (const tool of tools) {
    assert.equal(tool.inputSchema.type, "object");
    assert.deepEqual(tool.inputSchema.required, ["domain"]);
    assert.ok(tool.description.length > 40);
  }
  assert.equal(tools[0].inputSchema.properties.include_dns.type, "boolean");
});

test("detect_tech_stack returns technologies and tech-stack upgrade link", async () => {
  const mock = mockEnv();
  const { res, body } = await rpc("tools/call", { name: "detect_tech_stack", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(res.status, 200);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.technology_count, 3);
  assert.equal(data.technologies[0].name, "Cloudflare");
  assert.equal(data.include_dns, true);
  assert.equal(data.upgrade.rapidapi_url, RAPIDAPI.tech.rapidapi_url);
  assert.equal(data.upgrade.provider_profile, RAPIDAPI_PROVIDER_URL);
  assert.deepEqual(mock.calls, ["TECH_API /v1/detect/stripe.com?include_dns=true"]);
});

test("detect_tech_stack forwards include_dns=false and normalizes URLs", async () => {
  const mock = mockEnv();
  const { body } = await rpc(
    "tools/call",
    { name: "detect_tech_stack", arguments: { domain: "https://WWW.Stripe.com/pricing?x=1", include_dns: false } },
    mock.env
  );
  assert.equal(body.result.isError, false);
  assert.equal(body.result.structuredContent.include_dns, false);
  assert.deepEqual(mock.calls, ["TECH_API /v1/detect/stripe.com?include_dns=false"]);
});

test("audit_web_security returns score 81 grade A and security upgrade link", async () => {
  const mock = mockEnv();
  const { body } = await rpc("tools/call", { name: "audit_web_security", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.security_score, 81);
  assert.equal(data.grade, "A");
  assert.equal(data.security_headers.strict_transport_security.present, true);
  assert.equal(data.upgrade.rapidapi_url, RAPIDAPI.security.rapidapi_url);
  assert.equal(data.upgrade.provider_profile, RAPIDAPI_PROVIDER_URL);
  assert.deepEqual(mock.calls, ["SEC_AUDIT_API /v1/audit/stripe.com"]);
});

test("lookup_domain_whois returns registrar and WHOIS upgrade link", async () => {
  const mock = mockEnv();
  const { body } = await rpc("tools/call", { name: "lookup_domain_whois", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.registrar.name, "SafeNames Ltd.");
  assert.equal(data.dates.expires_at, "2027-09-11T04:00:00.000Z");
  assert.equal(data.transfer_locked, true);
  assert.equal(data.processing_ms, undefined);
  assert.equal(data.upgrade.rapidapi_url, RAPIDAPI.whois.rapidapi_url);
  assert.deepEqual(mock.calls, ["WHOIS_API /v1/whois/stripe.com"]);
});

test("extract_brand_kit returns colors, socials and brand upgrade link", async () => {
  const mock = mockEnv();
  const { body } = await rpc("tools/call", { name: "extract_brand_kit", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.company.name, "Stripe");
  assert.equal(data.colors.primary, "#665EFD");
  assert.equal(data.social_links.x, "https://x.com/stripe");
  assert.equal(data.upgrade.rapidapi_url, RAPIDAPI.brand.rapidapi_url);
  assert.equal(data.upgrade.provider_profile, RAPIDAPI_PROVIDER_URL);
  assert.deepEqual(mock.calls, ["BRAND_API /v1/brand/stripe.com"]);
});

test("full_domain_dossier runs all four sources and returns unified dossier", async () => {
  const mock = mockEnv();
  const { res, body } = await rpc("tools/call", { name: "full_domain_dossier", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(res.status, 200);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.status, "complete");
  assert.equal(data.sources_ok, 4);
  assert.equal(data.executive_summary.company.name, "Stripe");
  assert.equal(data.executive_summary.security.security_score, 81);
  assert.equal(data.executive_summary.security.grade, "A");
  assert.equal(data.executive_summary.registration.registrar, "SafeNames Ltd.");
  assert.deepEqual(data.executive_summary.tech_stack.technologies, ["Cloudflare", "Stripe", "Amazon Route 53"]);
  assert.equal(data.executive_summary.brand.primary_color, "#665EFD");
  assert.equal(data.sections.tech_stack.ok, true);
  assert.equal(data.sections.security.grade, "A");
  assert.equal(data.sections.whois.registrar.name, "SafeNames Ltd.");
  assert.equal(data.sections.brand.company.name, "Stripe");
  assert.equal(data.upgrade.provider_profile, RAPIDAPI_PROVIDER_URL);
  assert.equal(data.upgrade.apis.length, 4);
  assert.equal(mock.calls.length, 4);
  assert.match(body.result.content[0].text, /SafeNames/);
});

test("full_domain_dossier survives partial upstream failure", async () => {
  const mock = mockEnv({
    SEC_AUDIT_API: () => json({ success: false, error: { code: "upstream", message: "audit timeout" } }, 502),
    BRAND_API: "throw",
  });
  const { res, body } = await rpc("tools/call", { name: "full_domain_dossier", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(res.status, 200);
  assert.equal(body.result.isError, false);
  const data = body.result.structuredContent;
  assert.equal(data.status, "partial");
  assert.equal(data.sources_ok, 2);
  assert.deepEqual(data.unavailable_sections.sort(), ["brand", "security"]);
  assert.equal(data.sections.security.ok, false);
  assert.match(data.sections.security.error, /audit timeout/);
  assert.equal(data.sections.brand.ok, false);
  assert.match(data.sections.brand.error, /binding exploded/);
  assert.equal(data.sections.whois.registrar.name, "SafeNames Ltd.");
  assert.equal(data.executive_summary.registration.registrar, "SafeNames Ltd.");
  assert.equal(data.executive_summary.security, undefined);
  assert.equal(data.upgrade.apis.length, 4);
});

test("full_domain_dossier returns tool error when every source fails", async () => {
  const fail = () => json({ success: false, error: { message: "down" } }, 503);
  const mock = mockEnv({ TECH_API: fail, SEC_AUDIT_API: fail, WHOIS_API: fail, BRAND_API: fail });
  const { body } = await rpc("tools/call", { name: "full_domain_dossier", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(body.result.isError, true);
  assert.match(body.result.content[0].text, /all four sources failed/);
});

test("invalid domain is rejected before calling upstream", async () => {
  const mock = mockEnv();
  for (const bad of ["not_a_domain", "localhost", "", "   ", "bad domain.com", "http://", "-bad.com", "8.8.8.8"]) {
    const { res, body } = await rpc("tools/call", { name: "full_domain_dossier", arguments: { domain: bad } }, mock.env);
    assert.equal(res.status, 200);
    assert.equal(body.result.isError, true, "expected error for " + JSON.stringify(bad));
    assert.match(body.result.content[0].text, /domain/i);
  }
  const missing = await rpc("tools/call", { name: "lookup_domain_whois", arguments: {} }, mock.env);
  assert.equal(missing.body.result.isError, true);
  const wrongType = await rpc("tools/call", { name: "audit_web_security", arguments: { domain: 42 } }, mock.env);
  assert.equal(wrongType.body.result.isError, true);
  const badDns = await rpc("tools/call", { name: "detect_tech_stack", arguments: { domain: "stripe.com", include_dns: "maybe" } }, mock.env);
  assert.equal(badDns.body.result.isError, true);
  assert.match(badDns.body.result.content[0].text, /include_dns/);
  assert.equal(mock.calls.length, 0);
});

test("normalizeDomain strips protocol, www, path and port", () => {
  assert.equal(normalizeDomain("HTTPS://www.Example.CO.UK:443/a/b?c=1#d"), "example.co.uk");
  assert.equal(normalizeDomain("stripe.com."), "stripe.com");
  assert.equal(normalizeDomain(" shop.example.com "), "shop.example.com");
});

test("upstream invalid domain error is surfaced as tool error", async () => {
  const mock = mockEnv({
    WHOIS_API: () => json({ success: false, error: { code: "invalid_domain", message: "Domain must include a TLD, e.g. example.com" } }, 400),
  });
  const { body } = await rpc("tools/call", { name: "lookup_domain_whois", arguments: { domain: "example.invalidtld" } }, mock.env);
  assert.equal(body.result.isError, true);
  assert.match(body.result.content[0].text, /Domain must include a TLD/);
});

test("unbound service returns tool error", async () => {
  const { body } = await rpc("tools/call", { name: "extract_brand_kit", arguments: { domain: "stripe.com" } }, {});
  assert.equal(body.result.isError, true);
  assert.match(body.result.content[0].text, /not bound/);
});

test("unknown tool returns isError", async () => {
  const mock = mockEnv();
  const { res, body } = await rpc("tools/call", { name: "delete_everything", arguments: { domain: "stripe.com" } }, mock.env);
  assert.equal(res.status, 200);
  assert.equal(body.result.isError, true);
  assert.match(body.result.content[0].text, /Unknown tool/);
  assert.equal(mock.calls.length, 0);
});

test("unknown JSON-RPC method returns -32601", async () => {
  const { body } = await rpc("resources/list", {});
  assert.equal(body.error.code, -32601);
});

test("invalid JSON returns parse error", async () => {
  const res = await call("/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{not json" });
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error.code, -32700);
});

test("batch request returns array of responses", async () => {
  const res = await call("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify([
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
    ]),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.length, 2);
  assert.equal(body[1].result.tools.length, 5);
});
