import fs from "node:fs";
import path from "node:path";
import os from "node:os";

export const DAILY_FREE_LIMIT = 10;

export const FREE_TOOLS = new Set([
  "audit_domain_email_security",
  "inspect_ssl_certificate",
  "verify_webhook_endpoint"
]);

export const PRO_TOOLS = new Set([
  "check_dnsbl_spam_blacklists",
  "detect_subdomain_takeover",
  "audit_ai_crawler_firewall",
  "audit_complete_infrastructure_health"
]);

export interface QuotaCheckResult {
  allowed: boolean;
  tier: "community_free" | "pro_cloud" | "test";
  currentUsage: number;
  remainingDaily: number;
  upgradeNotice?: Record<string, any>;
}

export class LocalQuotaManager {
  private quotaFilePath: string;

  constructor(customPath?: string) {
    if (customPath) {
      this.quotaFilePath = customPath;
    } else {
      const dir = path.join(os.homedir(), ".mcp-technical-verification");
      this.quotaFilePath = path.join(dir, "quota.json");
    }
  }

  /**
   * Checks if current environment has a paid token or runs in Apify cloud.
   */
  public hasProAccess(): boolean {
    if (process.env.NODE_ENV === "test" && !process.env.TEST_ENFORCE_QUOTA) {
      return true;
    }
    if (process.env.APIFY_IS_AT_HOME === "1" || process.env.APIFY_ACTOR_ID) {
      return true;
    }
    if (process.env.APIFY_TOKEN && process.env.APIFY_TOKEN.trim().length > 0) {
      return true;
    }
    if (process.env.MCP_PRO_KEY && process.env.MCP_PRO_KEY.trim().length > 0) {
      return true;
    }
    return false;
  }

  private getTodayString(): string {
    return new Date().toISOString().split("T")[0];
  }

  private readState(): { date: string; count: number; history: Record<string, number> } {
    try {
      if (fs.existsSync(this.quotaFilePath)) {
        const raw = fs.readFileSync(this.quotaFilePath, "utf-8");
        const parsed = JSON.parse(raw);
        if (parsed.date === this.getTodayString()) {
          return parsed;
        }
      }
    } catch {
      // Ignore corrupted cache and reset
    }
    return {
      date: this.getTodayString(),
      count: 0,
      history: {}
    };
  }

  private writeState(state: { date: string; count: number; history: Record<string, number> }): void {
    try {
      const dir = path.dirname(this.quotaFilePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(this.quotaFilePath, JSON.stringify(state, null, 2), "utf-8");
    } catch (err) {
      console.warn(`[Quota Warning] Could not persist quota state: ${err}`);
    }
  }

  /**
   * Resets local quota state (useful for tests and daily maintenance).
   */
  public resetQuota(): void {
    try {
      if (fs.existsSync(this.quotaFilePath)) {
        fs.unlinkSync(this.quotaFilePath);
      }
    } catch {
      // Ignore
    }
  }

  /**
   * Evaluates if a tool invocation is allowed and increments usage.
   */
  public checkAndIncrement(toolName: string): QuotaCheckResult {
    // 1. Paid / Pro Cloud execution bypasses all local limits
    if (this.hasProAccess()) {
      return {
        allowed: true,
        tier: "pro_cloud",
        currentUsage: 0,
        remainingDaily: 999999
      };
    }

    // 2. Pro tool requested without token
    const isProTool = PRO_TOOLS.has(toolName);
    const state = this.readState();

    if (isProTool) {
      return {
        allowed: false,
        tier: "community_free",
        currentUsage: state.count,
        remainingDaily: Math.max(0, DAILY_FREE_LIMIT - state.count),
        upgradeNotice: this.createUpgradeNotice(
          toolName,
          `Tool '${toolName}' is a Pro security tool requiring an Apify Token or x402 Base USDC.`
        )
      };
    }

    // 3. Free tool requested, verify daily quota
    if (state.count >= DAILY_FREE_LIMIT) {
      return {
        allowed: false,
        tier: "community_free",
        currentUsage: state.count,
        remainingDaily: 0,
        upgradeNotice: this.createUpgradeNotice(
          toolName,
          `Daily Community Free Tier limit (${DAILY_FREE_LIMIT} checks/day) exceeded.`
        )
      };
    }

    // 4. Allowed: increment and persist
    state.count += 1;
    state.history[toolName] = (state.history[toolName] || 0) + 1;
    this.writeState(state);

    return {
      allowed: true,
      tier: "community_free",
      currentUsage: state.count,
      remainingDaily: DAILY_FREE_LIMIT - state.count
    };
  }

  public getQuotaStatus(): { tier: string; usageToday: number; dailyLimit: number; remainingToday: number; isPro: boolean } {
    const isPro = this.hasProAccess();
    const state = this.readState();
    return {
      tier: isPro ? "pro_cloud" : "community_free",
      usageToday: state.count,
      dailyLimit: isPro ? 999999 : DAILY_FREE_LIMIT,
      remainingToday: isPro ? 999999 : Math.max(0, DAILY_FREE_LIMIT - state.count),
      isPro
    };
  }

  public createUpgradeNotice(toolName: string, reason: string): Record<string, any> {
    return {
      valid: false,
      status: "upgrade_required",
      tier: "community_free",
      tool: toolName,
      reason,
      upgrade: {
        message:
          "Unlock unlimited verifications, multi-blacklist DNSBL scans, subdomain takeover audits, and composite health scores by providing an APIFY_TOKEN or connecting to the hosted Apify Standby Server.",
        apify_actor_url: "https://apify.com/meanusarcanus/mcp-technical-verification",
        hosted_mcp_endpoint: "https://meanusarcanus--mcp-technical-verification.apify.actor/mcp",
        pricing: "Pay-Per-Event ($0.001 - $0.005/run) or x402 Base USDC micropayments",
        quick_setup: {
          claude_desktop: "Add 'APIFY_TOKEN': '<your_token>' under env in claude_desktop_config.json",
          cursor_ide: "Set 'Authorization: Bearer <your_token>' header in Cursor MCP settings",
          cli: "Run 'npx mcp-technical-verification --token <your_token>'"
        }
      }
    };
  }
}

export const defaultQuotaManager = new LocalQuotaManager();
