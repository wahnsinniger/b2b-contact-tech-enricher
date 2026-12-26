import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

export function normalizeDomainInput(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (!s) return null;

  // Handle email input like "sales@stripe.com"
  if (s.includes("@") && !s.includes("://")) {
    const parts = s.split("@");
    s = parts[parts.length - 1].trim();
  }

  // Strip protocol if present
  if (!/^https?:\/\//i.test(s)) {
    s = `https://${s}`;
  }

  let parsed;
  try {
    parsed = new URL(s);
  } catch {
    return null;
  }

  const hostname = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (!hostname || hostname.length > 253 || !hostname.includes(".")) {
    return null;
  }
  if (!/^[a-z0-9.-]+$/.test(hostname)) {
    return null;
  }
  return hostname.replace(/^www\./, "");
}

export function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const normalized = ip.toLowerCase();

  // IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (normalized.startsWith("::ffff:")) {
    return isPrivateOrReservedIp(normalized.slice(7));
  }

  const version = net.isIP(normalized);
  if (version === 4) {
    const parts = normalized.split(".").map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (version === 6) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // ULA fc00::/7
    if (normalized.startsWith("fe8") || normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb")) {
      return true; // link-local fe80::/10
    }
    if (normalized.startsWith("ff")) return true; // multicast
    return false;
  }

  return true;
}

export async function assertSafePublicHost(hostname, lookupImpl = dns.lookup) {
  const host = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!host || BLOCKED_HOSTNAMES.has(host) || host.endsWith(".local") || host.endsWith(".internal")) {
    return { safe: false, reason: "blocked_hostname" };
  }

  if (net.isIP(host)) {
    return isPrivateOrReservedIp(host)
      ? { safe: false, reason: "private_ip_literal" }
      : { safe: true, reason: "" };
  }

  try {
    const records = await lookupImpl(host, { all: true });
    if (!Array.isArray(records) || records.length === 0) {
      return { safe: false, reason: "dns_unresolvable" };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { safe: false, reason: `private_resolved_ip:${rec.address}` };
      }
    }
    return { safe: true, reason: "" };
  } catch {
    return { safe: false, reason: "dns_lookup_failed" };
  }
}
