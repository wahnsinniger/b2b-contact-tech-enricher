const IGNORED_EMAIL_DOMAINS = new Set([
  "example.com",
  "example.org",
  "example.net",
  "domain.com",
  "yourdomain.com",
  "company.com",
  "email.com",
  "sentry.io",
  "sentry.wixpress.com",
  "wixpress.com",
  "wix.com",
  "w3.org",
  "schema.org",
  "googleusercontent.com",
]);

const ASSET_EXTENSIONS = /\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|woff2?|ttf|eot|mp4|webm|pdf|zip)$/i;

const PRIORITY_LOCAL_PREFIXES = [
  "sales",
  "hello",
  "hi",
  "contact",
  "info",
  "team",
  "support",
  "press",
  "partnerships",
  "partners",
  "business",
  "founder",
  "founders",
  "growth",
  "enterprise",
];

const TECH_SIGNATURES = [
  { name: "Shopify", html: [/cdn\.shopify\.com/i, /Shopify\.theme/i], headers: ["x-shopify-stage", "x-shopid"] },
  { name: "WooCommerce", html: [/wp-content\/plugins\/woocommerce/i, /woocommerce\.min\.js/i, /wc-blocks/i] },
  { name: "WordPress", html: [/wp-content\//i, /wp-includes\//i, /name=["']generator["'][^>]+wordpress/i] },
  { name: "Webflow", html: [/assets\.website-files\.com/i, /cdn\.prod\.website-files\.com/i, /data-wf-site=/i] },
  { name: "Framer", html: [/framerusercontent\.com/i, /name=["']generator["'][^>]+framer/i] },
  { name: "Squarespace", html: [/static\d*\.squarespace\.com/i, /squarespace-cdn\.com/i] },
  { name: "Wix", html: [/static\.wixstatic\.com/i, /wix-code/i] },
  { name: "Ghost", html: [/name=["']generator["'][^>]+ghost/i, /ghost-sdk/i] },
  { name: "Next.js", html: [/__NEXT_DATA__/i, /\/_next\/static\//i], headers: ["x-nextjs-cache"] },
  { name: "Nuxt", html: [/__NUXT__/i, /\/_nuxt\//i] },
  { name: "Astro", html: [/astro-island/i, /name=["']generator["'][^>]+astro/i] },
  { name: "Gatsby", html: [/___gatsby/i, /gatsby-/i] },
  { name: "React", html: [/react-dom/i, /data-reactroot/i, /__NEXT_DATA__/i] },
  { name: "Vue.js", html: [/vue\.runtime/i, /data-v-[a-f0-9]{6,}/i, /__NUXT__/i] },
  { name: "Svelte", html: [/__sveltekit/i, /svelte-/i] },
  { name: "Tailwind CSS", html: [/tailwindcss/i, /--tw-gradient/i] },
  { name: "Cloudflare", html: [/challenges\.cloudflare\.com/i, /cloudflareinsights\.com/i], headers: ["cf-ray", "cf-cache-status"], server: /cloudflare/i },
  { name: "Vercel", headers: ["x-vercel-id", "x-vercel-cache"], server: /vercel/i },
  { name: "Netlify", headers: ["x-nf-request-id"], server: /netlify/i },
  { name: "AWS CloudFront", headers: ["x-amz-cf-id", "x-amz-cf-pop"], server: /cloudfront/i },
  { name: "Fastly", headers: ["x-fastly-request-id", "fastly-restarts"] },
  { name: "Stripe", html: [/js\.stripe\.com/i, /checkout\.stripe\.com/i] },
  { name: "PayPal", html: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com/i] },
  { name: "Paddle", html: [/cdn\.paddle\.com/i] },
  { name: "HubSpot", html: [/js\.hs-scripts\.com/i, /js\.hsforms\.net/i, /hbspt\.forms/i] },
  { name: "Intercom", html: [/widget\.intercom\.io/i, /intercomSettings/i] },
  { name: "Zendesk", html: [/static\.zdassets\.com/i, /zendesk\.com\/embeddable/i] },
  { name: "Crisp", html: [/client\.crisp\.chat/i] },
  { name: "Segment", html: [/cdn\.segment\.com\/analytics\.js/i] },
  { name: "PostHog", html: [/app\.posthog\.com/i, /us\.i\.posthog\.com/i, /eu\.i\.posthog\.com/i] },
  { name: "Plausible", html: [/plausible\.io\/js\//i] },
  { name: "Google Tag Manager", html: [/googletagmanager\.com\/gtm\.js/i] },
  { name: "Google Analytics", html: [/googletagmanager\.com\/gtag\/js/i, /google-analytics\.com\/analytics\.js/i] },
  { name: "Sentry", html: [/browser\.sentry-cdn\.com/i, /sentry\.io/i] },
  { name: "Calendly", html: [/assets\.calendly\.com/i, /calendly\.com\//i] },
];

export function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/&#64;/g, "@")
    .replace(/&#46;/g, ".");
}

export function extractMetadata(html) {
  const raw = String(html || "");
  const titleMatch = raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const ogSiteMatch = raw.match(/<meta[^>]+property=["']og:site_name["'][^>]+content=["']([^"']+)["']/i)
    || raw.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:site_name["']/i);
  const descMatch = raw.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i)
    || raw.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i)
    || raw.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i);

  const rawTitle = decodeHtmlEntities(titleMatch?.[1] || "").replace(/\s+/g, " ").trim();
  const siteName = decodeHtmlEntities(ogSiteMatch?.[1] || "").replace(/\s+/g, " ").trim();
  const description = decodeHtmlEntities(descMatch?.[1] || "").replace(/\s+/g, " ").trim().slice(0, 320);

  let companyName = siteName || rawTitle;
  if (!siteName) {
    for (const sep of [" | ", " – ", " — ", " - ", ": "]) {
      if (companyName.includes(sep)) {
        companyName = companyName.split(sep)[0].trim();
        break;
      }
    }
  }

  return {
    companyName: companyName.slice(0, 120),
    description,
  };
}

export function extractEmails(html, rootDomain) {
  const decoded = decodeHtmlEntities(html);
  const candidates = new Set();

  // 1. Direct mailto: hrefs (highest trust)
  for (const m of decoded.matchAll(/mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,20})/gi)) {
    candidates.add(m[1].toLowerCase());
  }

  // 2. Visible text & raw HTML emails (strip scripts/styles first to reduce JS bundle noise)
  const stripped = decoded
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ");

  for (const m of stripped.matchAll(/\b([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,20})\b/g)) {
    candidates.add(m[1].toLowerCase());
  }

  // 3. Obfuscated "hello [at] company [dot] com"
  for (const m of stripped.matchAll(/\b([a-zA-Z0-9._%+-]{1,40})\s*(?:\[at\]|\(at\)|\sat\s)\s*([a-zA-Z0-9.-]+)\s*(?:\[dot\]|\(dot\)|\sdot\s)\s*([a-zA-Z]{2,10})\b/gi)) {
    candidates.add(`${m[1]}@${m[2]}.${m[3]}`.toLowerCase());
  }

  const root = String(rootDomain || "").toLowerCase();
  const valid = [];
  for (const email of candidates) {
    const [local, host] = email.split("@");
    if (!local || !host) continue;
    if (ASSET_EXTENSIONS.test(email)) continue;
    if (IGNORED_EMAIL_DOMAINS.has(host)) continue;
    if (host.includes("..") || local.startsWith(".") || local.endsWith(".")) continue;
    if (local.startsWith("u00") || /^[0-9a-f]{24,}$/.test(local)) continue;
    valid.push(email);
  }

  const scoreEmail = (email) => {
    const [local, host] = email.split("@");
    let score = 0;
    if (root && (host === root || host.endsWith(`.${root}`))) score += 100;
    const prefixIdx = PRIORITY_LOCAL_PREFIXES.findIndex((p) => local === p || local.startsWith(`${p}.`));
    if (prefixIdx >= 0) score += 40 - prefixIdx;
    if (local.includes("noreply") || local.includes("no-reply") || local.includes("donotreply")) score -= 60;
    if (local.includes("privacy") || local.includes("abuse") || local.includes("security") || local.includes("legal")) score -= 15;
    return score;
  };

  return valid.sort((a, b) => scoreEmail(b) - scoreEmail(a) || a.localeCompare(b)).slice(0, 15);
}

export function extractPhones(html) {
  const decoded = decodeHtmlEntities(html);
  const found = new Set();

  // Highest confidence: explicit tel: links
  for (const m of decoded.matchAll(/href=["']tel:([^"']+)["']/gi)) {
    const cleaned = m[1].replace(/[^\d+().\-\s]/g, "").trim();
    const digits = cleaned.replace(/\D/g, "");
    if (digits.length >= 7 && digits.length <= 15) {
      found.add(cleaned);
    }
  }

  // Secondary: visible text with explicit international "+" prefix or US (xxx) xxx-xxxx format
  const text = decoded
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ");

  for (const m of text.matchAll(/(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)|\d{1,4})[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)\s*\d{3}[\s.-]\d{4})/g)) {
    const cleaned = m[0].trim();
    const digits = cleaned.replace(/\D/g, "");
    if (digits.length >= 10 && digits.length <= 15) {
      found.add(cleaned);
    }
  }

  return Array.from(found).slice(0, 8);
}

export function extractSocials(html) {
  const raw = String(html || "");
  const socials = {
    linkedin: null,
    twitter: null,
    github: null,
    facebook: null,
    instagram: null,
    youtube: null,
    tiktok: null,
    discord: null,
  };

  const hrefs = [];
  for (const m of raw.matchAll(/href=["'](https?:\/\/[^"'#\s]+)["']/gi)) {
    hrefs.push(decodeHtmlEntities(m[1]));
  }

  for (const rawUrl of hrefs) {
    let u;
    try {
      u = new URL(rawUrl);
    } catch {
      continue;
    }
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const p = u.pathname.replace(/\/+$/, "");
    if (!p || p === "/") continue;

    if (!socials.linkedin && host === "linkedin.com" && (p.startsWith("/company/") || p.startsWith("/in/"))) {
      socials.linkedin = `https://www.linkedin.com${p}`;
    } else if (!socials.twitter && (host === "x.com" || host === "twitter.com") && !p.startsWith("/intent") && !p.startsWith("/share") && !p.startsWith("/home")) {
      socials.twitter = `https://${host}${p}`;
    } else if (!socials.github && host === "github.com" && !p.startsWith("/sponsors") && !p.startsWith("/features") && p.split("/").filter(Boolean).length <= 2) {
      socials.github = `https://github.com${p}`;
    } else if (!socials.facebook && host === "facebook.com" && !p.startsWith("/sharer") && !p.startsWith("/tr")) {
      socials.facebook = `https://www.facebook.com${p}`;
    } else if (!socials.instagram && host === "instagram.com" && !p.startsWith("/p/")) {
      socials.instagram = `https://www.instagram.com${p}`;
    } else if (!socials.youtube && (host === "youtube.com" || host === "youtu.be") && (p.startsWith("/@") || p.startsWith("/channel/") || p.startsWith("/c/"))) {
      socials.youtube = `https://www.youtube.com${p}`;
    } else if (!socials.tiktok && host === "tiktok.com" && p.startsWith("/@")) {
      socials.tiktok = `https://www.tiktok.com${p}`;
    } else if (!socials.discord && (host === "discord.gg" || (host === "discord.com" && p.startsWith("/invite/")))) {
      socials.discord = `https://${host}${p}`;
    }
  }

  return socials;
}

export function detectTechStack(html, headers = {}) {
  const body = String(html || "");
  const lowerHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    lowerHeaders[String(k).toLowerCase()] = String(v || "");
  }
  const serverVal = `${lowerHeaders["server"] || ""} ${lowerHeaders["x-powered-by"] || ""}`;

  const detected = [];
  for (const sig of TECH_SIGNATURES) {
    let matched = false;
    if (sig.headers && sig.headers.some((h) => Boolean(lowerHeaders[h]))) {
      matched = true;
    }
    if (!matched && sig.server && sig.server.test(serverVal)) {
      matched = true;
    }
    if (!matched && sig.html && sig.html.some((rx) => rx.test(body))) {
      matched = true;
    }
    if (matched) detected.push(sig.name);
  }
  return detected;
}

export function discoverContactSubpages(html, baseUrl, maxSubpages = 2) {
  if (maxSubpages <= 0) return [];
  let originUrl;
  try {
    originUrl = new URL(baseUrl);
  } catch {
    return [];
  }

  const rootHost = originUrl.hostname.toLowerCase().replace(/^www\./, "");
  const scored = new Map();

  for (const m of String(html || "").matchAll(/href=["']([^"'#]+)["']/gi)) {
    const rawHref = decodeHtmlEntities(m[1]).trim();
    if (!rawHref || rawHref.startsWith("mailto:") || rawHref.startsWith("tel:") || rawHref.startsWith("javascript:")) {
      continue;
    }
    let resolved;
    try {
      resolved = new URL(rawHref, originUrl);
    } catch {
      continue;
    }
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") continue;
    const host = resolved.hostname.toLowerCase().replace(/^www\./, "");
    if (host !== rootHost) continue;

    const p = resolved.pathname.toLowerCase();
    if (p === "/" || p === originUrl.pathname.toLowerCase()) continue;
    if (ASSET_EXTENSIONS.test(p)) continue;

    let priority = 0;
    if (/^\/(contact|contact-us|contactus|get-in-touch)(\/|$)/.test(p)) priority = 100;
    else if (/^\/(about|about-us|company|team)(\/|$)/.test(p)) priority = 70;
    else if (/^\/(imprint|impressum|legal|support)(\/|$)/.test(p)) priority = 50;
    else if (/contact/.test(p) && p.length < 40) priority = 40;

    if (priority > 0) {
      const canonical = `${resolved.origin}${resolved.pathname}`;
      if (!scored.has(canonical) || scored.get(canonical) < priority) {
        scored.set(canonical, priority);
      }
    }
  }

  return Array.from(scored.entries())
    .sort((a, b) => b[1] - a[1] || a[0].length - b[0].length)
    .slice(0, maxSubpages)
    .map(([u]) => u);
}

export function parseRobotsDisallows(robotsText) {
  const disallows = [];
  let inGlobalAgent = false;
  for (const rawLine of String(robotsText || "").split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line) continue;
    const [keyRaw, ...rest] = line.split(":");
    const key = (keyRaw || "").trim().toLowerCase();
    const val = rest.join(":").trim();
    if (key === "user-agent") {
      inGlobalAgent = val === "*";
    } else if (inGlobalAgent && key === "disallow" && val) {
      disallows.push(val);
    }
  }
  return disallows;
}

export function isPathAllowedByRobots(pathname, disallows = []) {
  for (const rule of disallows) {
    if (rule === "/") return false;
    if (rule && pathname.startsWith(rule)) return false;
  }
  return true;
}
