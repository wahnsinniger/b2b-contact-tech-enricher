# B2B Website Contact, Tech Stack & Email MX Enricher (Zero-Browser, MCP-Ready)

Turn a list of company domains, URLs, or email addresses into clean, sales-ready B2B intelligence in seconds—**without launching a headless browser**.

Built for **Clay, n8n, Make, Smartlead, outbound sales teams, and MCP AI agents** (`mcp.apify.com`). Runs comfortably in **256 MB RAM** with strict SSRF protection, `robots.txt` compliance, and **zero charge on dead or unreachable domains**.

---

## What It Extracts Per Domain

- **Public Contact Details**:
  - Ranked **emails** (same-domain contact emails like `sales@`, `hello@`, `contact@` prioritized first; decodes `mailto:` and obfuscated `[at]`/`[dot]` patterns; strips `.png`/`.webp`/Sentry/placeholder junk)
  - **Phone numbers** (`tel:` links and structured international/US numbers)
  - **Social profiles**: LinkedIn, X/Twitter, GitHub, Facebook, Instagram, YouTube, TikTok, Discord
  - Discovered `/contact` & `/about` subpage URLs (automatically crawls up to 2–5 high-signal subpages while respecting `robots.txt`)
- **30+ Tech Stack Signals (HTML + HTTP Headers)**:
  - Ecommerce & CMS: Shopify, WooCommerce, WordPress, Webflow, Framer, Squarespace, Wix, Ghost
  - Frameworks & Edge/CDN: Next.js, Nuxt, Astro, Gatsby, React, Vue.js, Svelte, Tailwind CSS, Cloudflare, Vercel, Netlify, AWS CloudFront, Fastly
  - Payments, CRM & Analytics: Stripe, PayPal, Paddle, HubSpot, Intercom, Zendesk, Crisp, Segment, PostHog, Plausible, Google Tag Manager, Google Analytics, Sentry, Calendly
- **Live DNS Email Deliverability Intelligence**:
  - Live **MX** lookup + inbox provider detection (**Google Workspace**, **Microsoft 365**, Proton Mail, Zoho, Fastmail, Cloudflare Email Routing, Mimecast, Proofpoint, AWS SES, Tencent Exmail, Alibaba Mail)
  - Live **SPF** (`v=spf1`) & **DMARC** (`_dmarc.<domain>`) verification
  - Composite **Deliverability Grade** (`A` / `B` / `C` / `F`) so your outbound sequences skip dead mail domains

---

## Transparent Pay-Per-Event Pricing ($0 Start Fee)

- **Zero start fee**: No upfront `apify-actor-start` surcharge.
- **Zero-result protection**: Dead, 4xx/5xx, unresolvable, or SSRF-blocked domains are logged in `RUN_SUMMARY` and **charged `$0.00`**.
- **Single event (`enriched-domain`)** with Apify Store Discounts:
  - Free plan: `$2.00 / 1,000` enriched domains (`$0.002` each)
  - Starter plan: `$1.80 / 1,000`
  - Scale plan: `$1.60 / 1,000`
  - Business plan: `$1.40 / 1,000`

---

## Sample Input (Pre-Filled Demo Ready to Click Start)

```json
{
  "domains": ["stripe.com", "apify.com", "linear.app"],
  "maxSubpagesPerDomain": 2,
  "checkDnsDeliverability": true,
  "respectRobotsTxt": true,
  "concurrency": 5
}
```

## Sample Output Item

```json
{
  "domain": "apify.com",
  "finalUrl": "https://apify.com/",
  "statusCode": 200,
  "companyName": "Apify",
  "primaryEmail": "hello@apify.com",
  "emails": ["hello@apify.com"],
  "phones": [],
  "linkedin": "https://www.linkedin.com/company/apifytech",
  "twitter": "https://x.com/apify",
  "github": "https://github.com/apify",
  "contactPageUrl": "https://apify.com/contact",
  "techStack": ["Next.js", "React", "Cloudflare", "HubSpot"],
  "emailProvider": "Google Workspace",
  "hasValidMx": true,
  "hasSpf": true,
  "hasDmarc": true,
  "deliverabilityGrade": "A",
  "pagesCrawled": 3
}
```

---

## Works Natively with MCP & n8n

- **Apify MCP (`https://mcp.apify.com`)**: Typed `input_schema.json`, `output_schema.json`, and `dataset_schema.json` `fields` allow Claude, Cursor, and ChatGPT agents to discover input/output structure before calling.
- **Local Stdio MCP Server**: Run `npm run mcp` to expose `enrich_b2b_domains` and `check_domain_email_dns` over JSON-RPC 2.0.
