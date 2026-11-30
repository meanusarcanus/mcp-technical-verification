import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import {
  LocalQuotaManager,
  DAILY_FREE_LIMIT,
  FREE_TOOLS,
  PRO_TOOLS
} from "../src/security/quota.js";

describe("Freemium Quota & Monetization Engine (src/security/quota.ts)", () => {
  const testDir = path.join(os.tmpdir(), "mcp-quota-test-" + Date.now());
  const testQuotaFile = path.join(testDir, "quota.json");
  let quotaManager: LocalQuotaManager;

  beforeEach(() => {
    process.env.TEST_ENFORCE_QUOTA = "1";
    delete process.env.APIFY_TOKEN;
    delete process.env.MCP_PRO_KEY;
    delete process.env.APIFY_IS_AT_HOME;
    delete process.env.APIFY_ACTOR_ID;

    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
    fs.mkdirSync(testDir, { recursive: true });
    quotaManager = new LocalQuotaManager(testQuotaFile);
  });

  afterEach(() => {
    delete process.env.TEST_ENFORCE_QUOTA;
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  });

  it("should classify tools correctly into Free and Pro sets", () => {
    expect(FREE_TOOLS.has("audit_domain_email_security")).toBe(true);
    expect(FREE_TOOLS.has("inspect_ssl_certificate")).toBe(true);
    expect(FREE_TOOLS.has("verify_webhook_endpoint")).toBe(true);

    expect(PRO_TOOLS.has("check_dnsbl_spam_blacklists")).toBe(true);
    expect(PRO_TOOLS.has("detect_subdomain_takeover")).toBe(true);
    expect(PRO_TOOLS.has("audit_ai_crawler_firewall")).toBe(true);
    expect(PRO_TOOLS.has("audit_complete_infrastructure_health")).toBe(true);
  });

  it("should allow free tool invocations up to DAILY_FREE_LIMIT", () => {
    for (let i = 1; i <= DAILY_FREE_LIMIT; i++) {
      const result = quotaManager.checkAndIncrement("audit_domain_email_security");
      expect(result.allowed).toBe(true);
      expect(result.tier).toBe("community_free");
      expect(result.currentUsage).toBe(i);
      expect(result.remainingDaily).toBe(DAILY_FREE_LIMIT - i);
    }

    // 11th call must be blocked
    const blocked = quotaManager.checkAndIncrement("audit_domain_email_security");
    expect(blocked.allowed).toBe(false);
    expect(blocked.tier).toBe("community_free");
    expect(blocked.remainingDaily).toBe(0);
    expect(blocked.upgradeNotice).toBeDefined();
    expect(blocked.upgradeNotice?.status).toBe("upgrade_required");
    expect(blocked.upgradeNotice?.upgrade?.apify_actor_url).toContain("apify.com");
  });

  it("should block Pro tools on community free tier and provide upgrade guidance", () => {
    const result = quotaManager.checkAndIncrement("detect_subdomain_takeover");
    expect(result.allowed).toBe(false);
    expect(result.tier).toBe("community_free");
    expect(result.upgradeNotice).toBeDefined();
    expect(result.upgradeNotice?.tool).toBe("detect_subdomain_takeover");
    expect(result.upgradeNotice?.reason).toContain("Pro security tool");
  });

  it("should bypass quota completely when APIFY_TOKEN is present", () => {
    process.env.APIFY_TOKEN = "apify_api_testToken123456789";

    // Should allow unlimited calls including Pro tools
    for (let i = 0; i < 25; i++) {
      const res = quotaManager.checkAndIncrement("detect_subdomain_takeover");
      expect(res.allowed).toBe(true);
      expect(res.tier).toBe("pro_cloud");
    }

    const status = quotaManager.getQuotaStatus();
    expect(status.isPro).toBe(true);
    expect(status.tier).toBe("pro_cloud");
  });

  it("should bypass quota when MCP_PRO_KEY is present", () => {
    process.env.MCP_PRO_KEY = "pro_license_valid_key";

    const res = quotaManager.checkAndIncrement("audit_complete_infrastructure_health");
    expect(res.allowed).toBe(true);
    expect(res.tier).toBe("pro_cloud");
  });

  it("should correctly report quota status via getQuotaStatus()", () => {
    const initialStatus = quotaManager.getQuotaStatus();
    expect(initialStatus.isPro).toBe(false);
    expect(initialStatus.usageToday).toBe(0);
    expect(initialStatus.remainingToday).toBe(10);

    quotaManager.checkAndIncrement("inspect_ssl_certificate");
    quotaManager.checkAndIncrement("verify_webhook_endpoint");

    const updatedStatus = quotaManager.getQuotaStatus();
    expect(updatedStatus.usageToday).toBe(2);
    expect(updatedStatus.remainingToday).toBe(8);
  });
});
