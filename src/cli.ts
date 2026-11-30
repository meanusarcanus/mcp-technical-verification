#!/usr/bin/env node
import fs from "fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createVerificationMcpServer } from "./server.js";
import { createExpressApp } from "./main.js";
import { auditCompleteInfrastructureHealth } from "./tools/compositeHealth.js";
import { verifyWebhookEndpoint } from "./tools/webhookProbe.js";

function setGitHubOutput(key: string, value: string | number | boolean) {
  const outputFile = process.env.GITHUB_OUTPUT;
  if (outputFile) {
    try {
      fs.appendFileSync(outputFile, `${key}=${value}\n`);
    } catch {
      // ignore in non-CI environments
    }
  }
}

async function handleVerifyCommand(args: string[]) {
  const targetDomain = args[1] || process.env.INPUT_DOMAIN;
  const webhookUrl = args.includes("--webhook")
    ? args[args.indexOf("--webhook") + 1]
    : process.env.INPUT_WEBHOOK_URL;
  const minScoreArg = args.includes("--min-score")
    ? parseInt(args[args.indexOf("--min-score") + 1], 10)
    : parseInt(process.env.INPUT_MIN_SCORE || "70", 10);
  const failOnError = args.includes("--no-fail")
    ? false
    : (process.env.INPUT_FAIL_ON_ERROR ?? "true") === "true";

  if (!targetDomain) {
    console.error("::error::Missing target domain. Usage: mcp-technical-verification verify <domain> [--webhook <url>] [--min-score <score>]");
    process.exit(1);
  }

  console.log(`\n🔍 [MCP Technical Verification] Auditing infrastructure for: ${targetDomain}`);
  const result = await auditCompleteInfrastructureHealth({
    domain: targetDomain,
    webhookUrl: webhookUrl || undefined
  });

  const score = result.reliabilityScore ?? 0;
  const status = result.rating || "UNKNOWN";
  const sslValid = result.ssl?.valid ?? false;
  const webhookReachable = result.webhook?.valid ?? false;

  setGitHubOutput("reliability-score", score);
  setGitHubOutput("status", status);
  setGitHubOutput("ssl-valid", sslValid);
  setGitHubOutput("webhook-reachable", webhookReachable);

  console.log(`\n======================================================`);
  console.log(` 📊 INFRASTRUCTURE HEALTH VERIFICATION RESULTS`);
  console.log(`======================================================`);
  console.log(` Target Domain:      ${targetDomain}`);
  console.log(` Overall Score:      ${score}/100 (${status})`);
  console.log(` SSL Certificate:    ${sslValid ? "✅ VALID (" + (result.ssl?.daysUntilExpiration ?? "?") + " days left)" : "❌ INVALID / FAILED"}`);
  if (webhookUrl) {
    console.log(` Webhook Probe:      ${webhookReachable ? "✅ REACHABLE (HTTP " + result.webhook?.status + ")" : "❌ UNREACHABLE"}`);
  }
  if (result.emailSecurity) {
    console.log(` Email (SPF/DMARC):  ${result.emailSecurity.status || "N/A"} (SPF: ${result.emailSecurity.spf?.policy || "none"}, DMARC: ${result.emailSecurity.dmarc?.policy || "none"})`);
  }

  if (result.issues && result.issues.length > 0) {
    console.log(`\n⚠️  Detected Issues:`);
    for (const issue of result.issues) {
      console.log(`   - ${issue}`);
    }
  }

  if (score < minScoreArg) {
    console.error(`\n::error::Reliability score ${score}/100 is below minimum threshold ${minScoreArg}/100!`);
    if (failOnError) {
      process.exit(1);
    }
  } else {
    console.log(`\n::notice::Verification passed with reliability score ${score}/100.`);
  }
}

async function handleWebhookCommand(args: string[]) {
  const url = args[1] || process.env.INPUT_WEBHOOK_URL;
  if (!url) {
    console.error("::error::Missing webhook URL. Usage: mcp-technical-verification webhook <url>");
    process.exit(1);
  }

  console.log(`\n⚡ [MCP Technical Verification] Probing webhook URL: ${url}`);
  const result = await verifyWebhookEndpoint({ url });

  setGitHubOutput("webhook-reachable", result.valid);
  setGitHubOutput("status-code", result.status ?? 0);

  console.log(` Reachable:    ${result.valid ? "✅ YES" : "❌ NO"}`);
  console.log(` Status:       HTTP ${result.status ?? "None"}`);
  console.log(` Latency:      ${result.ttfbMs ?? "?"}ms TTFB`);
  console.log(` TLS Active:   ${result.tlsValid ? "✅ YES" : "❌ NO"}`);

  if (!result.valid) {
    console.error(`::error::Webhook verification failed: ${result.reason || result.errorCode}`);
    process.exit(1);
  }
}

import { defaultQuotaManager } from "./security/quota.js";

async function runCli() {
  const args = process.argv.slice(2);
  const command = args[0];

  // Parse token / license flags
  if (args.includes("--token")) {
    const tokenIdx = args.indexOf("--token");
    if (tokenIdx !== -1 && args[tokenIdx + 1]) {
      process.env.APIFY_TOKEN = args[tokenIdx + 1];
    }
  }

  if (args.includes("--key")) {
    const keyIdx = args.indexOf("--key");
    if (keyIdx !== -1 && args[keyIdx + 1]) {
      process.env.MCP_PRO_KEY = args[keyIdx + 1];
    }
  }

  if (command === "quota" || args.includes("--quota")) {
    const status = defaultQuotaManager.getQuotaStatus();
    console.log(`\n======================================================`);
    console.log(` 📊 MCP TECHNICAL VERIFICATION - QUOTA & TIER STATUS`);
    console.log(`======================================================`);
    console.log(` Active Tier:     ${status.tier.toUpperCase()}`);
    console.log(` Pro / Paid:      ${status.isPro ? "✅ YES (Unlimited)" : "❌ NO (Community Free Tier)"}`);
    console.log(` Today's Usage:   ${status.usageToday} check(s)`);
    console.log(` Remaining Today: ${status.isPro ? "Unlimited" : status.remainingToday + " check(s)"}`);
    if (!status.isPro) {
      console.log(`\n💡 To unlock unlimited checks and all 7 Pro security tools:`);
      console.log(`   Run with: npx mcp-technical-verification --token <APIFY_TOKEN>`);
      console.log(`   Or set:   export APIFY_TOKEN=<your_apify_token>`);
      console.log(`   Upgrade:  https://apify.com/meanusarcanus/mcp-technical-verification`);
    }
    console.log(`======================================================\n`);
    return;
  }

  if (command === "verify") {
    await handleVerifyCommand(args);
    return;
  }

  if (command === "webhook") {
    await handleWebhookCommand(args);
    return;
  }

  const isHttp =
    args.includes("--http") ||
    process.env.PORT !== undefined ||
    process.env.APIFY_META_ORIGIN !== undefined;

  if (isHttp) {
    const port = parseInt(process.env.PORT || "8080", 10);
    const app = createExpressApp();
    app.listen(port, "0.0.0.0", () => {
      console.error(`[MCP Technical Verification] HTTP Server listening on port ${port}`);
      console.error(`[MCP Technical Verification] Endpoint: http://0.0.0.0:${port}/mcp`);
    });
  } else {
    // Default mode: Stdio transport for Claude Desktop, Cursor, Cline, Windsurf
    const server = createVerificationMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
  }
}

runCli().catch((err) => {
  console.error("Fatal error in MCP CLI:", err);
  process.exit(1);
});
