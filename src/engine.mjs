import { inspectDomainDns } from "./dns-intel.mjs";
import {
  detectTechStack,
  discoverContactSubpages,
  extractEmails,
  extractMetadata,
  extractPhones,
  extractSocials,
  isPathAllowedByRobots,
  parseRobotsDisallows,
} from "./extract.mjs";
import { assertSafePublicHost, normalizeDomainInput } from "./ssrf.mjs";

const USER_AGENT = "B2BContactTechEnricher/0.1 (+https://apify.com/wahnsinniger/b2b-contact-tech-enricher)";
const MAX_HTML_BYTES = 512 * 1024; // 512 KB cap per page to stay well within 256 MB RAM

async function fetchPageText(url, { fetchImpl, timeoutMs, lookupImpl }) {
  let currentUrl = url;
  for (let hop = 0; hop < 4; hop += 1) {
    const parsed = new URL(currentUrl);
    const safety = await assertSafePublicHost(parsed.hostname, lookupImpl);
    if (!safety.safe) {
      return { ok: false, statusCode: null, error: `ssrf_blocked:${safety.reason}`, finalUrl: currentUrl, html: "", headers: {} };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let resp;
    try {
      resp = await fetchImpl(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.5",
          "Accept-Language": "en-US,en;q=0.9",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      return {
        ok: false,
        statusCode: null,
        error: err?.name === "AbortError" ? "timeout" : `fetch_error:${err?.message || String(err)}`,
        finalUrl: currentUrl,
        html: "",
        headers: {},
      };
    }

    // Handle redirects manually so every redirect target is SSRF-checked
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      clearTimeout(timer);
      const location = resp.headers?.get?.("location");
      if (!location) {
        return { ok: false, statusCode: resp.status, error: "redirect_missing_location", finalUrl: currentUrl, html: "", headers: {} };
      }
      try {
        currentUrl = new URL(location, currentUrl).toString();
      } catch {
        return { ok: false, statusCode: resp.status, error: "invalid_redirect_url", finalUrl: currentUrl, html: "", headers: {} };
      }
      continue;
    }

    const headersObj = {};
    if (resp.headers && typeof resp.headers.forEach === "function") {
      resp.headers.forEach((v, k) => {
        headersObj[k.toLowerCase()] = v;
      });
    } else if (resp.headers && typeof resp.headers === "object") {
      for (const [k, v] of Object.entries(resp.headers)) {
        headersObj[k.toLowerCase()] = String(v);
      }
    }

    if (resp.status >= 400) {
      clearTimeout(timer);
      return { ok: false, statusCode: resp.status, error: `http_${resp.status}`, finalUrl: currentUrl, html: "", headers: headersObj };
    }

    const contentType = headersObj["content-type"] || "";
    if (contentType && !/(text\/|html|xml|json)/i.test(contentType)) {
      clearTimeout(timer);
      return { ok: false, statusCode: resp.status, error: "non_text_content", finalUrl: currentUrl, html: "", headers: headersObj };
    }

    let html = "";
    try {
      const fullText = await resp.text();
      html = fullText.slice(0, MAX_HTML_BYTES);
    } catch {
      html = "";
    } finally {
      clearTimeout(timer);
    }

    return { ok: true, statusCode: resp.status, error: "", finalUrl: currentUrl, html, headers: headersObj };
  }

  return { ok: false, statusCode: null, error: "too_many_redirects", finalUrl: currentUrl, html: "", headers: {} };
}

export async function enrichSingleDomain(rawInput, options = {}) {
  const {
    maxSubpagesPerDomain = 2,
    checkDnsDeliverability = true,
    respectRobotsTxt = true,
    requestTimeoutMs = 10000,
    fetchImpl = globalThis.fetch,
    dnsApi,
    lookupImpl,
  } = options;

  const domain = normalizeDomainInput(rawInput);
  if (!domain) {
    return { reachable: false, skipReason: "invalid_domain", domain: String(rawInput || "") };
  }

  const hostCheck = await assertSafePublicHost(domain, lookupImpl);
  if (!hostCheck.safe) {
    return { reachable: false, skipReason: `ssrf_or_dns:${hostCheck.reason}`, domain };
  }

  const homeRes = await fetchPageText(`https://${domain}/`, {
    fetchImpl,
    timeoutMs: requestTimeoutMs,
    lookupImpl,
  });

  if (!homeRes.ok) {
    return {
      reachable: false,
      skipReason: homeRes.error || "unreachable",
      domain,
      statusCode: homeRes.statusCode,
    };
  }

  let disallows = [];
  if (respectRobotsTxt && maxSubpagesPerDomain > 0) {
    try {
      const origin = new URL(homeRes.finalUrl).origin;
      const robotsRes = await fetchPageText(`${origin}/robots.txt`, {
        fetchImpl,
        timeoutMs: Math.min(requestTimeoutMs, 4000),
        lookupImpl,
      });
      if (robotsRes.ok && robotsRes.html) {
        disallows = parseRobotsDisallows(robotsRes.html);
      }
    } catch {
      disallows = [];
    }
  }

  const subpages = discoverContactSubpages(homeRes.html, homeRes.finalUrl, maxSubpagesPerDomain).filter((u) => {
    try {
      return isPathAllowedByRobots(new URL(u).pathname, disallows);
    } catch {
      return false;
    }
  });

  const subResults = await Promise.all(
    subpages.map((u) => fetchPageText(u, { fetchImpl, timeoutMs: requestTimeoutMs, lookupImpl })),
  );

  const combinedHtml = [homeRes.html, ...subResults.filter((r) => r.ok).map((r) => r.html)].join("\n");
  const pagesCrawled = 1 + subResults.filter((r) => r.ok).length;

  const meta = extractMetadata(homeRes.html);
  const emails = extractEmails(combinedHtml, domain);
  const phones = extractPhones(combinedHtml);
  const socials = extractSocials(combinedHtml);
  const techStack = detectTechStack(homeRes.html, homeRes.headers);

  const dnsIntel = checkDnsDeliverability
    ? await inspectDomainDns(domain, dnsApi, fetchImpl)
    : {
        hasValidMx: null,
        hasSpf: null,
        hasDmarc: null,
        mxHosts: [],
        emailProvider: null,
        deliverabilityGrade: null,
      };

  const contactPageUrl =
    subpages.find((u) => /contact/i.test(u)) ||
    subpages[0] ||
    null;

  return {
    reachable: true,
    item: {
      domain,
      finalUrl: homeRes.finalUrl,
      statusCode: homeRes.statusCode,
      companyName: meta.companyName || domain,
      description: meta.description,
      primaryEmail: emails[0] || null,
      emails,
      phones,
      linkedin: socials.linkedin,
      twitter: socials.twitter,
      github: socials.github,
      socials,
      contactPageUrl,
      techStack,
      emailProvider: dnsIntel.emailProvider,
      hasValidMx: dnsIntel.hasValidMx,
      hasSpf: dnsIntel.hasSpf,
      hasDmarc: dnsIntel.hasDmarc,
      mxHosts: dnsIntel.mxHosts,
      deliverabilityGrade: dnsIntel.deliverabilityGrade,
      pagesCrawled,
      enrichedAt: new Date().toISOString(),
    },
  };
}

export async function runEnrichmentPipeline(input = {}, deps = {}) {
  const rawDomains = Array.isArray(input.domains) && input.domains.length > 0
    ? input.domains
    : ["stripe.com", "apify.com", "linear.app"];

  const seen = new Set();
  const uniqueInputs = [];
  for (const d of rawDomains) {
    const norm = normalizeDomainInput(d);
    const key = norm || `raw:${String(d).trim()}`;
    if (!seen.has(key)) {
      seen.add(key);
      uniqueInputs.push(d);
    }
  }

  const concurrency = Math.max(1, Math.min(15, Number(input.concurrency) || 5));
  const items = [];
  const skipped = [];
  let cursor = 0;

  async function worker() {
    while (cursor < uniqueInputs.length) {
      const idx = cursor;
      cursor += 1;
      const raw = uniqueInputs[idx];
      const res = await enrichSingleDomain(raw, {
        maxSubpagesPerDomain: input.maxSubpagesPerDomain ?? 2,
        checkDnsDeliverability: input.checkDnsDeliverability !== false,
        respectRobotsTxt: input.respectRobotsTxt !== false,
        requestTimeoutMs: input.requestTimeoutMs ?? 10000,
        fetchImpl: deps.fetchImpl || globalThis.fetch,
        dnsApi: deps.dnsApi,
        lookupImpl: deps.lookupImpl,
      });

      if (res.reachable && res.item) {
        items.push(res.item);
      } else {
        skipped.push({
          input: String(raw),
          domain: res.domain,
          reason: res.skipReason || "unreachable",
          statusCode: res.statusCode ?? null,
        });
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, uniqueInputs.length) }, () => worker()));

  return {
    items,
    stats: {
      requestedCount: rawDomains.length,
      uniqueCount: uniqueInputs.length,
      enrichedCount: items.length,
      skippedCount: skipped.length,
      skipped,
    },
  };
}
