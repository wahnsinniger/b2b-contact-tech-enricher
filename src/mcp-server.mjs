import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { inspectDomainDns } from "./dns-intel.mjs";
import { runEnrichmentPipeline } from "./engine.mjs";
import { normalizeDomainInput } from "./ssrf.mjs";

export const MCP_TOOLS = [
  {
    name: "enrich_b2b_domains",
    description:
      "Enrich company domains with public emails, phones, social links, 30+ tech stack signals, and live DNS MX/SPF/DMARC deliverability (zero browser).",
    inputSchema: {
      type: "object",
      properties: {
        domains: {
          type: "array",
          items: { type: "string" },
          description: "List of company domains, URLs, or emails.",
        },
        maxSubpagesPerDomain: { type: "integer", default: 2 },
        checkDnsDeliverability: { type: "boolean", default: true },
      },
      required: ["domains"],
    },
  },
  {
    name: "check_domain_email_dns",
    description:
      "Inspect live MX, SPF, and DMARC records for a domain to identify inbox provider (Google Workspace, Microsoft 365, etc.) and deliverability grade.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Company domain or email address." },
      },
      required: ["domain"],
    },
  },
];

export async function handleMcpRequest(req) {
  const { id, method, params } = req || {};
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "b2b-contact-tech-enricher-mcp", version: "0.1.0" },
      },
    };
  }
  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }
  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (toolName === "enrich_b2b_domains") {
      const res = await runEnrichmentPipeline(args);
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] },
      };
    }
    if (toolName === "check_domain_email_dns") {
      const domain = normalizeDomainInput(args.domain);
      if (!domain) {
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify({ error: "Invalid domain" }) }] },
        };
      }
      const intel = await inspectDomainDns(domain);
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify({ domain, ...intel }, null, 2) }] },
      };
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } };
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${method}` } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      if (req.id === undefined) return;
      const resp = await handleMcpRequest(req);
      process.stdout.write(`${JSON.stringify(resp)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: String(err) } })}\n`,
      );
    }
  });
}
