# Domain Intel MCP

Remote [Model Context Protocol](https://modelcontextprotocol.io) server for domain intelligence.

Give it a domain and get the **technology stack** (315 signatures), a **web security posture score and grade**, **IANA RDAP WHOIS** registration data, and the **brand kit** — or all four at once as a single B2B dossier. Works with Cursor, Claude Desktop, Windsurf, and Cline over Streamable HTTP.

- MCP endpoint: `https://domain-intel-mcp.minjae-nova.workers.dev/mcp`
- Official MCP Registry: `dev.workers.minjae-nova.domain-intel-mcp/domain-intel`
- Health: `https://domain-intel-mcp.minjae-nova.workers.dev/health`
- Production REST APIs: [RapidAPI provider profile](https://rapidapi.com/user/minjaenova)

## Install

### Cursor

Add to `~/.cursor/mcp.json` or the project `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "domain-intel": {
      "url": "https://domain-intel-mcp.minjae-nova.workers.dev/mcp"
    }
  }
}
```

### Claude Desktop

Claude Desktop supports remote servers through `mcp-remote`. Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "domain-intel": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://domain-intel-mcp.minjae-nova.workers.dev/mcp"]
    }
  }
}
```

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "domain-intel": {
      "serverUrl": "https://domain-intel-mcp.minjae-nova.workers.dev/mcp"
    }
  }
}
```

### Cline

In Cline MCP settings, add a remote server with transport **Streamable HTTP** and URL:

```
https://domain-intel-mcp.minjae-nova.workers.dev/mcp
```

## Tools

| Tool | Arguments | What it returns |
| --- | --- | --- |
| `detect_tech_stack` | `domain`, `include_dns` (default `true`) | 315 technology signatures: frameworks, CMS, SaaS, payments, analytics, CDN/hosting, and DNS providers, with confidence and evidence |
| `audit_web_security` | `domain` | Security headers (HSTS, CSP, cookies, CORS), TLS / Certificate Transparency, CAA, DNSSEC, DMARC, security.txt, 0–100 score and A+–F grade, prioritized findings |
| `lookup_domain_whois` | `domain` | IANA RDAP (1,205 TLDs): registrar, creation and expiry dates, availability, EPP status and transfer lock, nameservers, DNSSEC |
| `extract_brand_kit` | `domain` | Logos, icons, Open Graph image, hex color palette, verified social links, company metadata, key pages |
| `full_domain_dossier` | `domain` | Runs all four in parallel and returns one executive B2B dossier. If one source fails, the other sections are still returned |

`domain` accepts a bare domain or a URL (`stripe.com`, `https://www.stripe.com/pricing`).

Every tool response includes structured content plus an `upgrade` object linking to the matching production RapidAPI listing and the [provider profile](https://rapidapi.com/user/minjaenova).

## Production APIs on RapidAPI

| API | Listing |
| --- | --- |
| Website tech stack, SaaS and DNS detector | [Global Website Tech Stack, SaaS and DNS Detector](https://rapidapi.com/minjaenova/api/global-website-tech-stack-saas-and-dns-detector) |
| Web security headers, TLS and vulnerability posture | [Global Web Security Headers, TLS and Vulnerability Posture](https://rapidapi.com/minjaenova/api/global-web-security-headers-tls-and-vulnerability-posture) |
| Domain WHOIS, RDAP, availability and DNS | [Global Domain WHOIS, RDAP, Availability and DNS Intelligence](https://rapidapi.com/minjaenova/api/global-domain-whois-rdap-availability-and-dns-intelligence) |
| Company brand, logo, colors and social intelligence | [Global Company Brand, Logo, Colors and Social Intelligence](https://rapidapi.com/minjaenova/api/global-company-brand-logo-colors-and-social-intelligence) |

## Example

```bash
curl -sS https://domain-intel-mcp.minjae-nova.workers.dev/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"full_domain_dossier","arguments":{"domain":"stripe.com"}}}'
```

For `stripe.com` the dossier reports 17 detected technologies, security score `81` (grade `A`), registrar `SafeNames Ltd.` expiring `2027-09-11`, and the Stripe brand kit (primary color `#665EFD`).

## Protocol

JSON-RPC 2.0 over Streamable HTTP on `POST /mcp`.

Supported methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.

Other endpoints:

- `GET /health`
- `GET /` landing JSON
- `GET /.well-known/mcp/server-card.json`

The server is a Cloudflare Worker that calls four backend Workers through service bindings: `tech-stack-detector-api`, `web-security-audit-api`, `domain-rdap-whois-api`, and `brand-intel-api`.

## Development

```bash
npm test
```

## License

MIT
