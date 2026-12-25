// Domain Intel Remote MCP Server — Streamable HTTP (JSON-RPC 2.0)
// Aggregates four live Cloudflare Workers through service bindings:
//   TECH_API      -> tech-stack-detector-api
//   SEC_AUDIT_API -> web-security-audit-api
//   WHOIS_API     -> domain-rdap-whois-api
//   BRAND_API     -> brand-intel-api

export const SERVICE_NAME = "domain-intel-mcp";
export const SERVICE_VERSION = "1.0.0";
export const REGISTRY_NAME = "dev.workers.minjae-nova.domain-intel-mcp/domain-intel";
export const PUBLIC_BASE = "https://domain-intel-mcp.minjae-nova.workers.dev";
export const GITHUB_URL = "https://github.com/matkang/domain-intel-mcp";
export const RAPIDAPI_PROVIDER_URL = "https://rapidapi.com/user/minjaenova";

export const RAPIDAPI = {
  tech: {
    product: "Global Website Tech Stack, SaaS and DNS Detector",
    rapidapi_url: "https://rapidapi.com/minjaenova/api/global-website-tech-stack-saas-and-dns-detector",
    plans: { BASIC: "free tier for evaluation", PRO: "$29/mo", ULTRA: "$79/mo", MEGA: "$149/mo" },
  },
  security: {
    product: "Global Web Security Headers, TLS and Vulnerability Posture",
    rapidapi_url: "https://rapidapi.com/minjaenova/api/global-web-security-headers-tls-and-vulnerability-posture",
    plans: { BASIC: "free tier for evaluation", PRO: "$19/mo", ULTRA: "$49/mo", MEGA: "$99/mo" },
  },
  whois: {
    product: "Global Domain WHOIS, RDAP, Availability and DNS Intelligence",
    rapidapi_url: "https://rapidapi.com/minjaenova/api/global-domain-whois-rdap-availability-and-dns-intelligence",
    plans: { BASIC: "free tier for evaluation", PRO: "$19/mo", ULTRA: "$49/mo", MEGA: "$99/mo" },
  },
  brand: {
    product: "Global Company Brand, Logo, Colors and Social Intelligence",
    rapidapi_url: "https://rapidapi.com/minjaenova/api/global-company-brand-logo-colors-and-social-intelligence",
    plans: { BASIC: "free tier for evaluation", PRO: "$19/mo", ULTRA: "$49/mo", MEGA: "$99/mo" },
  },
};

// Public key proof record for Official MCP Registry HTTP authentication (public key only).
export const MCP_REGISTRY_AUTH_RECORD = "v=MCPv1; k=ed25519; p=8d/RRhzCNnBCcQCTHkc9OGlrx4t2WPIIEPxlRbUJRYM=\n";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Accept",
  "Access-Control-Expose-Headers": "Mcp-Session-Id",
  "Access-Control-Max-Age": "86400",
};

function upgradeFor(key) {
  const p = RAPIDAPI[key];
  return {
    product: p.product,
    message:
      "This MCP server is for interactive research. For high-volume or production REST access, subscribe on RapidAPI.",
    rapidapi_url: p.rapidapi_url,
    provider_profile: RAPIDAPI_PROVIDER_URL,
    plans: p.plans,
  };
}

function upgradeAll() {
  return {
    message:
      "This MCP server is for interactive research. For high-volume or production REST access, subscribe to the matching APIs on RapidAPI.",
    provider_profile: RAPIDAPI_PROVIDER_URL,
    apis: Object.values(RAPIDAPI).map((p) => ({ product: p.product, rapidapi_url: p.rapidapi_url, plans: p.plans })),
  };
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function rpcError(id, code, message, status = 200) {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

class ToolError extends Error {
  constructor(message) {
    super(message);
    this.name = "ToolError";
  }
}

const domainSchema = {
  type: "string",
  minLength: 1,
  maxLength: 300,
  description:
    "Domain name or URL, e.g. \"stripe.com\", \"www.stripe.com\" or \"https://stripe.com/pricing\". Protocol, path, port and a leading www. are stripped automatically.",
};

export const MCP_TOOLS = [
  {
    name: "detect_tech_stack",
    title: "Detect website tech stack",
    description:
      "Detect the technology stack of a domain using 315 technology signatures: frameworks, CMS, ecommerce and payment providers, analytics, CDN/hosting, auth, email infrastructure, ads pixels, business SaaS, plus DNS-based providers (MX, NS, TXT verification records). Returns detected technologies with confidence and evidence, category grouping, and SaaS usage signals.",
    inputSchema: {
      type: "object",
      properties: {
        domain: domainSchema,
        include_dns: {
          type: "boolean",
          default: true,
          description: "Include DNS-based signals (MX, NS, TXT). Default true.",
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "audit_web_security",
    title: "Audit web security posture",
    description:
      "Run a full external security posture audit for a domain: HTTPS enforcement and redirect chain, security headers (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP), cookie flags, CORS misconfiguration, information leakage, DNS CAA, DNSSEC, DMARC, Certificate Transparency logs, and security.txt. Returns a 0-100 security score, an A+ to F grade, and prioritized findings with recommendations.",
    inputSchema: {
      type: "object",
      properties: { domain: domainSchema },
      required: ["domain"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "lookup_domain_whois",
    title: "Look up domain WHOIS / RDAP",
    description:
      "Look up domain registration data through IANA RDAP bootstrap (1,205 TLDs) with DNS fallback: registration status and availability, registrar name and IANA ID, creation, update and expiry dates, domain age, days until expiry, EPP status codes and transfer lock, nameservers, and DNSSEC delegation.",
    inputSchema: {
      type: "object",
      properties: { domain: domainSchema },
      required: ["domain"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "extract_brand_kit",
    title: "Extract brand kit",
    description:
      "Extract a company's brand kit from its website: company name, tagline and description, primary logo, icon and Open Graph image, ranked logo candidates, hex color palette with primary color, verified social profile links (X, LinkedIn, GitHub, YouTube, Instagram, Facebook and more), key pages, JSON-LD organization metadata, and a completeness score.",
    inputSchema: {
      type: "object",
      properties: { domain: domainSchema },
      required: ["domain"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "full_domain_dossier",
    title: "Build full domain dossier",
    description:
      "Build one unified B2B intelligence dossier for a domain by running tech stack detection, web security audit, WHOIS/RDAP lookup, and brand kit extraction in parallel. Returns an executive summary (company, technologies, security score and grade, registrar, expiry, brand colors and socials) plus the four detailed sections. If one source fails, the dossier is still returned with that section marked unavailable.",
    inputSchema: {
      type: "object",
      properties: { domain: domainSchema },
      required: ["domain"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
];

function asObject(args) {
  if (args == null) return {};
  if (typeof args !== "object" || Array.isArray(args)) {
    throw new ToolError("Invalid arguments: expected an object.");
  }
  return args;
}

// Normalize a user-supplied domain or URL into a bare hostname.
export function normalizeDomain(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new ToolError("Invalid arguments: 'domain' is required and must be a non-empty string.");
  }
  let s = raw.trim();
  if (s.length > 300) throw new ToolError("Invalid arguments: 'domain' is too long (max 300 characters).");
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  s = s.split(/[/?#]/)[0];
  s = s.replace(/^[^@]*@/, "");
  s = s.replace(/:\d+$/, "");
  s = s.replace(/\.+$/, "").toLowerCase();
  if (s.startsWith("www.")) s = s.slice(4);
  if (!s) throw new ToolError("Invalid domain: '" + raw + "' does not contain a hostname.");
  if (/[\s_\\]/.test(s) || !/^[a-z0-9.-]+$/.test(s) && !s.startsWith("xn--") && !s.includes("xn--")) {
    // Allow IDN unicode letters; reject obvious junk.
    if (/[\s_\\/:@]/.test(s) || !/^[\p{L}\p{N}.-]+$/u.test(s)) {
      throw new ToolError("Invalid domain: '" + raw + "' is not a valid domain name. Example: stripe.com");
    }
  }
  if (!s.includes(".")) {
    throw new ToolError("Invalid domain: '" + raw + "' must include a public suffix, e.g. stripe.com");
  }
  const labels = s.split(".");
  if (labels.some((l) => !l || l.length > 63 || l.startsWith("-") || l.endsWith("-"))) {
    throw new ToolError("Invalid domain: '" + raw + "' is not a valid domain name. Example: stripe.com");
  }
  if (s.length > 253) throw new ToolError("Invalid domain: '" + raw + "' is too long.");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    throw new ToolError("Invalid domain: IP addresses are not supported. Provide a domain name, e.g. stripe.com");
  }
  return s;
}

function optionalBool(args, key, fallback) {
  if (args[key] == null || args[key] === "") return fallback;
  const v = args[key];
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    if (s === "true" || s === "1") return true;
    if (s === "false" || s === "0") return false;
  }
  throw new ToolError("Invalid arguments: '" + key + "' must be a boolean.");
}

const UPSTREAMS = {
  TECH_API: { host: "tech-stack-detector-api", label: "Tech stack detector" },
  SEC_AUDIT_API: { host: "web-security-audit-api", label: "Web security audit" },
  WHOIS_API: { host: "domain-rdap-whois-api", label: "Domain WHOIS/RDAP" },
  BRAND_API: { host: "brand-intel-api", label: "Brand intelligence" },
};

async function callUpstream(env, binding, path) {
  const meta = UPSTREAMS[binding];
  const svc = env && env[binding];
  if (!svc || typeof svc.fetch !== "function") {
    throw new ToolError(meta.label + " service is not bound. Expected service binding " + binding + ".");
  }
  let response;
  try {
    response = await svc.fetch(
      new Request("https://" + meta.host + path, {
        method: "GET",
        headers: { Accept: "application/json", "User-Agent": "domain-intel-mcp/1.0" },
      })
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ToolError(meta.label + " request failed: " + msg);
  }
  let body = null;
  const text = await response.text();
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  if (!response.ok || (body && body.success === false)) {
    const detail =
      (body && body.error && (body.error.message || body.error.code)) ||
      (body && body.message) ||
      "HTTP " + response.status;
    throw new ToolError(meta.label + " lookup failed: " + detail);
  }
  if (!body || typeof body !== "object") {
    throw new ToolError(meta.label + " returned an empty or invalid response.");
  }
  return body;
}

function omit(obj, keys) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (!keys.includes(k)) out[k] = v;
  }
  return out;
}

async function fetchTech(env, domain, includeDns) {
  const data = await callUpstream(
    env,
    "TECH_API",
    "/v1/detect/" + encodeURIComponent(domain) + "?include_dns=" + (includeDns ? "true" : "false")
  );
  return {
    domain: data.domain ?? domain,
    final_url: data.final_url ?? null,
    http_status: data.http_status ?? null,
    technology_count: data.technology_count ?? (Array.isArray(data.technologies) ? data.technologies.length : 0),
    categories_detected: data.categories_detected ?? [],
    technologies: (data.technologies ?? []).map((t) => ({
      name: t.name,
      category: t.category,
      confidence: t.confidence,
      version: t.version ?? null,
      evidence: Array.isArray(t.evidence) ? t.evidence.slice(0, 3) : [],
    })),
    by_category: data.by_category ?? {},
    saas_signals: data.saas_signals ?? {},
    dns: data.dns ?? null,
    signatures_available: 315,
  };
}

async function fetchSecurity(env, domain) {
  const data = await callUpstream(env, "SEC_AUDIT_API", "/v1/audit/" + encodeURIComponent(domain));
  return {
    domain: data.domain ?? domain,
    security_score: data.security_score ?? null,
    grade: data.grade ?? null,
    headers_score: data.headers_score ?? null,
    headers_grade: data.headers_grade ?? null,
    score_breakdown: data.score_breakdown ?? null,
    https: data.https ?? null,
    redirect_chain: data.redirect_chain ?? null,
    security_headers: data.security_headers ?? {},
    cors: data.cors ?? null,
    cookies: data.cookies ?? null,
    information_leakage: data.information_leakage ?? null,
    dns: data.dns ?? null,
    certificate_transparency: data.certificate_transparency ?? null,
    security_txt: data.security_txt ?? null,
    findings: data.findings ?? [],
    findings_summary: data.findings_summary ?? null,
  };
}

async function fetchWhois(env, domain) {
  const data = await callUpstream(env, "WHOIS_API", "/v1/whois/" + encodeURIComponent(domain));
  return omit({ ...data, domain: data.domain ?? domain }, ["success", "processing_ms", "cached"]);
}

async function fetchBrand(env, domain) {
  const data = await callUpstream(env, "BRAND_API", "/v1/brand/" + encodeURIComponent(domain));
  return omit({ ...data, domain: data.domain ?? domain }, ["success", "processing_ms", "cached"]);
}

function names(list) {
  return (Array.isArray(list) ? list : []).map((t) => (typeof t === "string" ? t : t && t.name)).filter(Boolean);
}

function buildSummary(domain, parts) {
  const { tech, security, whois, brand } = parts;
  const summary = { domain };
  if (brand) {
    summary.company = brand.company
      ? {
          name: brand.company.name ?? null,
          tagline: brand.company.tagline ?? null,
          description: brand.company.description ?? null,
        }
      : null;
    summary.brand = {
      primary_logo_url: brand.primary_logo_url ?? null,
      primary_color: brand.colors ? brand.colors.primary ?? null : null,
      social_links: brand.social_links
        ? Object.fromEntries(Object.entries(brand.social_links).filter(([, v]) => v))
        : {},
    };
  }
  if (tech) {
    summary.tech_stack = {
      technology_count: tech.technology_count,
      technologies: tech.technologies.map((t) => t.name),
      categories_detected: tech.categories_detected,
      saas_signals: tech.saas_signals,
    };
  }
  if (security) {
    summary.security = {
      security_score: security.security_score,
      grade: security.grade,
      findings_summary: security.findings_summary,
      top_findings: (security.findings || []).slice(0, 5).map((f) => ({
        severity: f.severity,
        check: f.check,
        message: f.message,
      })),
      hsts: security.security_headers && security.security_headers.strict_transport_security
        ? security.security_headers.strict_transport_security.present ?? null
        : null,
      dnssec: security.dns && security.dns.dnssec ? security.dns.dnssec : null,
    };
  }
  if (whois) {
    summary.registration = {
      registered: whois.registered ?? null,
      registrar: whois.registrar ? whois.registrar.name ?? null : null,
      created_at: whois.dates ? whois.dates.created_at ?? null : null,
      expires_at: whois.dates ? whois.dates.expires_at ?? null : null,
      days_until_expiry: whois.dates ? whois.dates.days_until_expiry ?? null : null,
      domain_age_days: whois.dates ? whois.dates.domain_age_days ?? null : null,
      transfer_locked: whois.transfer_locked ?? null,
      status: whois.status ?? [],
      nameservers: whois.nameservers ?? [],
    };
  }
  return summary;
}

export async function handleToolCall(env, name, rawArgs) {
  const args = asObject(rawArgs);
  const known = MCP_TOOLS.some((t) => t.name === name);
  if (!known) throw new ToolError("Unknown tool: " + (name || "(missing name)"));
  const domain = normalizeDomain(args.domain);

  if (name === "detect_tech_stack") {
    const includeDns = optionalBool(args, "include_dns", true);
    const data = await fetchTech(env, domain, includeDns);
    return { tool: name, include_dns: includeDns, ...data, upgrade: upgradeFor("tech") };
  }

  if (name === "audit_web_security") {
    const data = await fetchSecurity(env, domain);
    return { tool: name, ...data, upgrade: upgradeFor("security") };
  }

  if (name === "lookup_domain_whois") {
    const data = await fetchWhois(env, domain);
    return { tool: name, ...data, upgrade: upgradeFor("whois") };
  }

  if (name === "extract_brand_kit") {
    const data = await fetchBrand(env, domain);
    return { tool: name, ...data, upgrade: upgradeFor("brand") };
  }

  if (name === "full_domain_dossier") {
    const started = Date.now();
    const settled = await Promise.allSettled([
      fetchTech(env, domain, true),
      fetchSecurity(env, domain),
      fetchWhois(env, domain),
      fetchBrand(env, domain),
    ]);
    const keys = ["tech_stack", "security", "whois", "brand"];
    const sections = {};
    const parts = {};
    const partKeys = ["tech", "security", "whois", "brand"];
    const errors = {};
    let okCount = 0;
    settled.forEach((r, i) => {
      if (r.status === "fulfilled") {
        okCount++;
        sections[keys[i]] = { ok: true, ...r.value };
        parts[partKeys[i]] = r.value;
      } else {
        const reason = r.reason instanceof Error ? r.reason.message : String(r.reason);
        sections[keys[i]] = { ok: false, error: reason };
        errors[keys[i]] = reason;
      }
    });
    if (okCount === 0) {
      throw new ToolError(
        "Domain dossier failed: all four sources failed for " + domain + ". " + JSON.stringify(errors)
      );
    }
    return {
      tool: name,
      domain,
      status: okCount === 4 ? "complete" : "partial",
      sources_ok: okCount,
      sources_total: 4,
      unavailable_sections: Object.keys(errors),
      executive_summary: buildSummary(domain, parts),
      sections,
      processing_ms: Date.now() - started,
      upgrade: upgradeAll(),
    };
  }

  throw new ToolError("Unknown tool: " + (name || "(missing name)"));
}

function landingBody() {
  return {
    name: "Domain Intel MCP — tech stack, web security, WHOIS/RDAP, and brand intelligence",
    registry_name: REGISTRY_NAME,
    version: SERVICE_VERSION,
    transport: "streamable-http",
    protocol: "JSON-RPC 2.0",
    description:
      "Remote MCP server for Cursor, Claude Desktop, Windsurf, and Cline. Detect 315+ website technologies, audit security headers/TLS/CT posture, look up IANA RDAP WHOIS, extract brand kits, and build a full domain dossier in one call.",
    endpoints: {
      mcp: PUBLIC_BASE + "/mcp",
      health: PUBLIC_BASE + "/health",
      server_card: PUBLIC_BASE + "/.well-known/mcp/server-card.json",
      registry_auth: PUBLIC_BASE + "/.well-known/mcp-registry-auth",
    },
    methods: ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"],
    tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
    production_apis: {
      provider_profile: RAPIDAPI_PROVIDER_URL,
      apis: Object.values(RAPIDAPI).map((p) => ({ name: p.product, rapidapi_url: p.rapidapi_url, plans: p.plans })),
    },
    repository: GITHUB_URL,
    client_config: {
      cursor: { mcpServers: { "domain-intel": { url: PUBLIC_BASE + "/mcp" } } },
      note: "Point any Streamable HTTP MCP client at " + PUBLIC_BASE + "/mcp",
    },
  };
}

function serverCard() {
  return {
    name: REGISTRY_NAME,
    title: "Domain Intel",
    description:
      "Domain intelligence for AI agents: tech stack detection (315 signatures), web security posture grade, IANA RDAP WHOIS, brand kit, and a unified full domain dossier.",
    version: SERVICE_VERSION,
    websiteUrl: RAPIDAPI_PROVIDER_URL,
    repository: { url: GITHUB_URL, source: "github" },
    remotes: [{ type: "streamable-http", url: PUBLIC_BASE + "/mcp" }],
    tools: MCP_TOOLS.map((t) => t.name),
  };
}

async function upstreamHealth(env, binding) {
  const svc = env && env[binding];
  if (!svc || typeof svc.fetch !== "function") return "unbound";
  try {
    const res = await svc.fetch(new Request("https://" + UPSTREAMS[binding].host + "/health", { method: "GET" }));
    return res.ok ? "ok" : "error";
  } catch {
    return "error";
  }
}

async function handleOneRpc(body, env) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { status: 400, payload: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } } };
  }
  const id = body.id ?? null;
  const method = typeof body.method === "string" ? body.method : "";

  if (method.startsWith("notifications/")) {
    return { status: 202, payload: null };
  }

  if (body.jsonrpc && body.jsonrpc !== "2.0") {
    return { status: 200, payload: { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid Request: jsonrpc must be 2.0" } } };
  }

  if (method === "initialize") {
    const clientProto =
      body.params && typeof body.params.protocolVersion === "string" ? body.params.protocolVersion : "2025-03-26";
    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: clientProto,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVICE_NAME, version: SERVICE_VERSION, title: "Domain Intel" },
          instructions:
            "Use detect_tech_stack, audit_web_security, lookup_domain_whois, or extract_brand_kit for one facet of a domain, or full_domain_dossier to get all four in one call. Production REST usage: " +
            RAPIDAPI_PROVIDER_URL,
        },
      },
    };
  }

  if (method === "ping") {
    return { status: 200, payload: { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    return { status: 200, payload: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }

  if (method === "tools/call") {
    const params = body.params && typeof body.params === "object" ? body.params : {};
    const toolName = typeof params.name === "string" ? params.name : "";
    try {
      const output = await handleToolCall(env, toolName, params.arguments);
      return {
        status: 200,
        payload: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
            isError: false,
          },
        },
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        status: 200,
        payload: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: msg }],
            isError: true,
          },
        },
      };
    }
  }

  return { status: 200, payload: { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found: " + method } } };
}

async function handleMcpRequest(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (Array.isArray(body)) {
    if (body.length === 0) return rpcError(null, -32600, "Invalid Request", 400);
    const responses = [];
    let sawNotificationOnly = true;
    for (const item of body) {
      const one = await handleOneRpc(item, env);
      if (one.payload != null) {
        sawNotificationOnly = false;
        responses.push(one.payload);
      }
    }
    if (sawNotificationOnly) return new Response(null, { status: 202, headers: CORS_HEADERS });
    return jsonResponse(responses);
  }

  const one = await handleOneRpc(body, env);
  if (one.payload == null) return new Response(null, { status: 202, headers: CORS_HEADERS });
  return jsonResponse(one.payload, one.status);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (pathname === "/.well-known/mcp-registry-auth") {
      return new Response(MCP_REGISTRY_AUTH_RECORD, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          ...CORS_HEADERS,
        },
      });
    }

    if (pathname === "/.well-known/mcp/server-card.json" || pathname === "/.well-known/mcp.json") {
      return jsonResponse(serverCard());
    }

    if (pathname === "/health") {
      const [tech, sec, whois, brand] = await Promise.all([
        upstreamHealth(env, "TECH_API"),
        upstreamHealth(env, "SEC_AUDIT_API"),
        upstreamHealth(env, "WHOIS_API"),
        upstreamHealth(env, "BRAND_API"),
      ]);
      return jsonResponse({
        status: "ok",
        service: SERVICE_NAME,
        version: SERVICE_VERSION,
        transport: "streamable-http",
        registry_name: REGISTRY_NAME,
        tools: MCP_TOOLS.map((t) => t.name),
        upstreams: {
          tech_stack_detector_api: tech,
          web_security_audit_api: sec,
          domain_rdap_whois_api: whois,
          brand_intel_api: brand,
        },
      });
    }

    if (pathname === "/mcp") {
      if (request.method === "POST") return handleMcpRequest(request, env);
      return jsonResponse(
        {
          service: SERVICE_NAME,
          transport: "streamable-http",
          message: "Send JSON-RPC 2.0 POST requests to /mcp (methods: initialize, tools/list, tools/call, ping).",
        },
        405,
        { Allow: "POST, OPTIONS" }
      );
    }

    if (pathname === "/") {
      return jsonResponse(landingBody());
    }

    return jsonResponse({ error: "Not found", path: pathname }, 404);
  },
};
