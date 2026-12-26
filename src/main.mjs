import { pathToFileURL } from "node:url";
import { runEnrichmentPipeline } from "./engine.mjs";
import { createActorRuntime } from "./runtime.mjs";

export async function runActor(localOptions = {}) {
  const runtime = await createActorRuntime(localOptions);
  const { input, log } = runtime;

  try {
    log.info("Starting B2B Website Contact, Tech Stack & Email MX Enricher", {
      mode: runtime.mode,
      isPpeActive: runtime.isPpeActive,
      domainsCount: Array.isArray(input.domains) ? input.domains.length : 3,
      checkDnsDeliverability: input.checkDnsDeliverability !== false,
    });

    const { items, stats } = await runEnrichmentPipeline(input, {
      fetchImpl: localOptions.fetchImpl || globalThis.fetch,
      dnsApi: localOptions.dnsApi,
      lookupImpl: localOptions.lookupImpl,
    });

    // Zero-result protection: dead, unreachable, or SSRF-blocked domains are never billed.
    let pushedCount = 0;
    for (const item of items) {
      const ok = await runtime.pushAndCharge(item, "enriched-domain");
      if (!ok) {
        log.warning("Stopping early because user spending limit was reached.", {
          pushedCount,
          remainingItems: items.length - pushedCount,
        });
        break;
      }
      pushedCount += 1;
    }

    const summary = {
      mode: runtime.mode,
      isPpeActive: runtime.isPpeActive,
      pushedAndCharged: pushedCount,
      ...stats,
    };
    await runtime.setSummary(summary);
    log.info("Run complete", {
      pushedAndCharged: pushedCount,
      enrichedCount: stats.enrichedCount,
      skippedCount: stats.skippedCount,
    });
    await runtime.exit();
    return { summary, runtime };
  } catch (err) {
    log.error("Run failed", { message: err instanceof Error ? err.message : String(err) });
    await runtime.exit(err);
    throw err;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runActor().catch((err) => {
    console.error(err);
    process.exitCode = 1;
  });
}
