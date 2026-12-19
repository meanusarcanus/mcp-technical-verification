import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createExpressApp } from "../src/main.js";
import { BASE_USDC_ADDRESS } from "../src/security/x402.js";

describe("A2A Agent Card & JSON-RPC message/send", () => {
  let server: Server;
  let baseUrl: string;

  beforeAll(async () => {
    process.env.X402_ENFORCE = "false";
    const app = createExpressApp();
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("serves valid A2A Agent Card at /.well-known/agent.json and /.well-known/agent-card.json", async () => {
    const res = await fetch(`${baseUrl}/.well-known/agent.json`);
    expect(res.status).toBe(200);
    const card = (await res.json()) as {
      protocolVersion: string;
      name: string;
      url: string;
      skills: Array<{ id: string }>;
      capabilities: { extensions: Array<{ params: { asset: string } }> };
    };
    expect(card.protocolVersion).toBe("0.3.0");
    expect(card.name).toBe("Technical Verification Guard");
    expect(card.url).toBe(`${baseUrl}/a2a`);
    expect(card.skills.map((s) => s.id)).toEqual(
      expect.arrayContaining([
        "audit_domain_email_security",
        "inspect_ssl_certificate",
        "audit_complete_infrastructure_health"
      ])
    );
    expect(card.capabilities.extensions[0].params.asset).toBe(BASE_USDC_ADDRESS);

    const aliasRes = await fetch(`${baseUrl}/.well-known/agent-card.json`);
    expect(aliasRes.status).toBe(200);
    expect(await aliasRes.json()).toEqual(card);
  });

  it("handles agent/getAuthenticatedExtendedCard, message/send, and JSON-RPC error codes", async () => {
    const cardRpcRes = await fetch(`${baseUrl}/a2a`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "card-1",
        method: "agent/getAuthenticatedExtendedCard"
      })
    });
    expect(cardRpcRes.status).toBe(200);
    const cardRpc = (await cardRpcRes.json()) as { result: { name: string } };
    expect(cardRpc.result.name).toBe("Technical Verification Guard");

    const badMethodRes = await fetch(`${baseUrl}/a2a`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "bad-1", method: "tasks/nope" })
    });
    expect(badMethodRes.status).toBe(200);
    const badMethod = (await badMethodRes.json()) as { error: { code: number } };
    expect(badMethod.error.code).toBe(-32601);

    const badSkillRes = await fetch(`${baseUrl}/a2a`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "bad-2",
        method: "message/send",
        params: {
          message: {
            parts: [{ kind: "data", data: { skill: "nonexistent_skill" } }]
          }
        }
      })
    });
    expect(badSkillRes.status).toBe(200);
    const badSkill = (await badSkillRes.json()) as { error: { code: number } };
    expect(badSkill.error.code).toBe(-32602);
  });

  it("enforces HTTP 402 on POST /a2a message/send when X402_ENFORCE=true", async () => {
    process.env.X402_ENFORCE = "true";
    const enforcedApp = createExpressApp();
    let enforcedServer!: Server;
    let enforcedUrl = "";
    await new Promise<void>((resolve) => {
      enforcedServer = enforcedApp.listen(0, "127.0.0.1", () => {
        const addr = enforcedServer.address() as AddressInfo;
        enforcedUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });

    try {
      const unpaidRes = await fetch(`${enforcedUrl}/a2a`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "pay-1",
          method: "message/send",
          params: {
            message: {
              parts: [
                {
                  kind: "data",
                  data: { skill: "inspect_ssl_certificate", hostname: "cloudflare.com" }
                }
              ]
            }
          }
        })
      });
      expect(unpaidRes.status).toBe(402);
      expect(unpaidRes.headers.get("payment-required")).toBeTruthy();

      // Free discovery remains 200 even when X402_ENFORCE=true
      const cardRes = await fetch(`${enforcedUrl}/.well-known/agent.json`);
      expect(cardRes.status).toBe(200);
    } finally {
      process.env.X402_ENFORCE = "false";
      await new Promise<void>((resolve) => enforcedServer.close(() => resolve()));
    }
  });
});
