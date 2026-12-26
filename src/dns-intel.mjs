import dns from "node:dns/promises";

export function detectEmailProvider(mxRecords = []) {
  const exchanges = mxRecords
    .map((r) => String(r?.exchange || r || "").toLowerCase())
    .filter(Boolean);
  if (exchanges.length === 0) return null;

  const joined = exchanges.join(" ");
  if (joined.includes("google.com") || joined.includes("googlemail.com") || joined.includes("aspmx.l.google")) {
    return "Google Workspace";
  }
  if (joined.includes("outlook.com") || joined.includes("protection.outlook") || joined.includes("microsoft")) {
    return "Microsoft 365";
  }
  if (joined.includes("protonmail.ch") || joined.includes("proton.me")) {
    return "Proton Mail";
  }
  if (joined.includes("zoho.com") || joined.includes("zoho.eu") || joined.includes("zoho.in")) {
    return "Zoho Mail";
  }
  if (joined.includes("messagingengine.com") || joined.includes("fastmail")) {
    return "Fastmail";
  }
  if (joined.includes("mx.cloudflare.net")) {
    return "Cloudflare Email Routing";
  }
  if (joined.includes("mimecast.com")) {
    return "Mimecast";
  }
  if (joined.includes("pphosted.com") || joined.includes("proofpoint")) {
    return "Proofpoint";
  }
  if (joined.includes("amazonses.com")) {
    return "AWS SES";
  }
  if (joined.includes("mailgun.org")) {
    return "Mailgun";
  }
  if (joined.includes("improvmx.com")) {
    return "ImprovMX";
  }
  if (joined.includes("qq.com") || joined.includes("exmail.qq")) {
    return "Tencent Exmail";
  }
  if (joined.includes("mxhichina.com") || joined.includes("aliyun")) {
    return "Alibaba Enterprise Mail";
  }
  if (joined.includes("yandex.net") || joined.includes("yandex.ru")) {
    return "Yandex 360";
  }
  if (joined.includes("icloud.com")) {
    return "iCloud Custom Domain";
  }
  return `Custom MX (${exchanges[0]})`;
}

export function gradeDeliverability({ hasValidMx, hasSpf, hasDmarc }) {
  if (!hasValidMx) return "F";
  if (hasSpf && hasDmarc) return "A";
  if (hasSpf || hasDmarc) return "B";
  return "C";
}

async function resolveTxtWithDohFallback(host, dnsApi, fetchImpl) {
  let records = [];
  try {
    const txt = await dnsApi.resolveTxt(host);
    records = (txt || []).map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks)));
  } catch {
    records = [];
  }

  // Enterprise domains often have 20-50 TXT records (>512B UDP DNS truncation);
  // fall back to Cloudflare DoH JSON when SPF/DMARC isn't found in local stub response.
  const hasTarget = records.some((line) => /^(v=spf1|v=dmarc1)\b/i.test(line.replace(/^"|"$/g, "").trim()));
  if (!hasTarget && typeof fetchImpl === "function") {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      const resp = await fetchImpl(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=TXT`,
        { headers: { Accept: "application/dns-json" }, signal: controller.signal },
      );
      clearTimeout(timer);
      if (resp.ok) {
        const json = await resp.json();
        const answers = Array.isArray(json?.Answer) ? json.Answer : [];
        const dohRecords = answers
          .filter((a) => a?.type === 16 && typeof a.data === "string")
          .map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""));
        if (dohRecords.length > records.length) {
          records = dohRecords;
        }
      }
    } catch {
      // Keep native DNS result
    }
  }
  return records;
}

export async function inspectDomainDns(domain, dnsApi = dns, fetchImpl = globalThis.fetch) {
  let mxRecords = [];
  let hasValidMx = false;
  let hasSpf = false;
  let hasDmarc = false;

  try {
    const mx = await dnsApi.resolveMx(domain);
    mxRecords = Array.isArray(mx)
      ? mx
          .filter((r) => r?.exchange && r.exchange !== ".")
          .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
      : [];
    hasValidMx = mxRecords.length > 0;
  } catch {
    hasValidMx = false;
  }

  const spfRecords = await resolveTxtWithDohFallback(domain, dnsApi, fetchImpl);
  hasSpf = spfRecords.some((line) => /^v=spf1\b/i.test(line.replace(/^"|"$/g, "").trim()));

  const dmarcRecords = await resolveTxtWithDohFallback(`_dmarc.${domain}`, dnsApi, fetchImpl);
  hasDmarc = dmarcRecords.some((line) => /^v=dmarc1\b/i.test(line.replace(/^"|"$/g, "").trim()));

  return {
    hasValidMx,
    hasSpf,
    hasDmarc,
    mxHosts: mxRecords.slice(0, 5).map((r) => r.exchange.toLowerCase()),
    emailProvider: detectEmailProvider(mxRecords),
    deliverabilityGrade: gradeDeliverability({ hasValidMx, hasSpf, hasDmarc }),
  };
}
