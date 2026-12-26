import assert from "node:assert/strict";
import test from "node:test";
import { detectEmailProvider, gradeDeliverability, inspectDomainDns } from "../src/dns-intel.mjs";
import {
  detectTechStack,
  discoverContactSubpages,
  extractEmails,
  extractMetadata,
  extractPhones,
  extractSocials,
  isPathAllowedByRobots,
  parseRobotsDisallows,
} from "../src/extract.mjs";
import { runActor } from "../src/main.mjs";
import { handleMcpRequest } from "../src/mcp-server.mjs";
import { assertSafePublicHost, isPrivateOrReservedIp, normalizeDomainInput } from "../src/ssrf.mjs";

test("SSRF guard blocks loopback, private ranges, cloud metadata, and normalizes domains/emails", async () => {
  assert.equal(normalizeDomainInput("sales@Stripe.com"), "stripe.com");
  assert.equal(normalizeDomainInput("https://www.linear.app/pricing"), "linear.app");
  assert.equal(normalizeDomainInput("localhost"), null);

  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("10.0.0.5"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:192.168.1.1"), true);
  assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);

  const blocked = await assertSafePublicHost("metadata.google.internal");
  assert.equal(blocked.safe, false);

  const resolvedPrivate = await assertSafePublicHost("evil.test", async () => [
    { address: "169.254.169.254", family: 4 },
  ]);
  assert.equal(resolvedPrivate.safe, false);
});

test("extractors rank same-domain emails first, filter asset/noise emails, extract phones/socials/tech", () => {
  const html = `
    <html>
      <head>
        <title>Acme Cloud | Modern Infrastructure</title>
        <meta name="description" content="Fast B2B developer platform." />
        <script src="https://js.stripe.com/v3/"></script>
        <script src="https://js.hs-scripts.com/12345.js"></script>
      </head>
      <body>
        <a href="/contact">Contact Us</a>
        <a href="/about">About</a>
        <a href="mailto:sales@acme.io">Sales</a>
        <a href="tel:+1 (415) 555-0199">Call</a>
        <a href="https://www.linkedin.com/company/acme-cloud/">LinkedIn</a>
        <a href="https://github.com/acme-cloud">GitHub</a>
        <p>Reach hello [at] acme [dot] io or backup@gmail.com or hero@2x.png or fake@example.com</p>
        <script id="__NEXT_DATA__">{}</script>
      </body>
    </html>
  `;

  const meta = extractMetadata(html);
  assert.equal(meta.companyName, "Acme Cloud");
  assert.equal(meta.description, "Fast B2B developer platform.");

  const emails = extractEmails(html, "acme.io");
  assert.deepEqual(emails, ["sales@acme.io", "hello@acme.io", "backup@gmail.com"]);

  const phones = extractPhones(html);
  assert.ok(phones.includes("+1 (415) 555-0199"));

  const socials = extractSocials(html);
  assert.equal(socials.linkedin, "https://www.linkedin.com/company/acme-cloud");
  assert.equal(socials.github, "https://github.com/acme-cloud");

  const tech = detectTechStack(html, { "cf-ray": "abc123", server: "cloudflare" });
  assert.ok(tech.includes("Next.js"));
  assert.ok(tech.includes("Stripe"));
  assert.ok(tech.includes("HubSpot"));
  assert.ok(tech.includes("Cloudflare"));

  const subpages = discoverContactSubpages(html, "https://acme.io/", 2);
  assert.deepEqual(subpages, ["https://acme.io/contact", "https://acme.io/about"]);

  const disallows = parseRobotsDisallows("User-agent: *\nDisallow: /private\n");
  assert.equal(isPathAllowedByRobots("/contact", disallows), true);
  assert.equal(isPathAllowedByRobots("/private/team", disallows), false);
});

test("DNS intelligence identifies mail provider and grades deliverability", async () => {
  assert.equal(detectEmailProvider([{ exchange: "aspmx.l.google.com", priority: 1 }]), "Google Workspace");
  assert.equal(gradeDeliverability({ hasValidMx: true, hasSpf: true, hasDmarc: true }), "A");
  assert.equal(gradeDeliverability({ hasValidMx: false, hasSpf: true, hasDmarc: true }), "F");

  const intel = await inspectDomainDns("acme.io", {
    async resolveMx() {
      return [{ exchange: "acme-io.mail.protection.outlook.com", priority: 10 }];
    },
    async resolveTxt(host) {
      if (host === "_dmarc.acme.io") return [["v=DMARC1; p=reject"]];
      return [["v=spf1 include:spf.protection.outlook.com -all"]];
    },
  });
  assert.equal(intel.emailProvider, "Microsoft 365");
  assert.equal(intel.deliverabilityGrade, "A");
});

test("runActor skips dead/SSRF domains ($0 charged) and respects user spending caps", async () => {
  const mockFetch = async (url) => {
    if (url.includes("dead.test")) {
      return { status: 503, headers: new Headers(), text: async () => "" };
    }
    if (url.endsWith("/robots.txt")) {
      return { status: 200, headers: new Headers({ "content-type": "text/plain" }), text: async () => "User-agent: *\nAllow: /" };
    }
    return {
      status: 200,
      headers: new Headers({ "content-type": "text/html", "x-vercel-id": "iad1::1" }),
      text: async () => `<title>Good Co</title><a href="mailto:hello@good1.test">Email</a>`,
    };
  };
  const mockLookup = async (host) => {
    if (host === "internal.test") return [{ address: "10.0.0.1", family: 4 }];
    return [{ address: "93.184.216.34", family: 4 }];
  };
  const mockDns = {
    async resolveMx() {
      return [{ exchange: "aspmx.l.google.com", priority: 1 }];
    },
    async resolveTxt() {
      return [["v=spf1 include:_spf.google.com ~all"]];
    },
  };

  const { summary, runtime } = await runActor({
    skipDiskWrite: true,
    maxChargedEvents: 1,
    input: {
      domains: ["good1.test", "good2.test", "dead.test", "internal.test"],
      maxSubpagesPerDomain: 0,
      concurrency: 1,
    },
    fetchImpl: mockFetch,
    lookupImpl: mockLookup,
    dnsApi: mockDns,
  });

  assert.equal(summary.enrichedCount, 2);
  assert.equal(summary.skippedCount, 2);
  assert.equal(summary.pushedAndCharged, 1);
  assert.equal(runtime.getLocalState().chargedEvents, 1);
});

test("MCP server exposes enrich_b2b_domains and check_domain_email_dns", async () => {
  const resp = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal(resp.result.tools.length, 2);
  assert.equal(resp.result.tools[0].name, "enrich_b2b_domains");
});
