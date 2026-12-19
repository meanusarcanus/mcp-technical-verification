import { randomUUID } from "node:crypto";
import { z } from "zod";
import { BASE_USDC_ADDRESS, DEFAULT_MERCHANT_WALLET } from "./security/x402.js";
import { auditAiCrawlerFirewall } from "./tools/aiFirewallAudit.js";
import { auditCompleteInfrastructureHealth } from "./tools/compositeHealth.js";
import { checkDnsblSpamBlacklists } from "./tools/dnsblCheck.js";
import { auditDomainEmailSecurity } from "./tools/emailSecurity.js";
import { inspectSslCertificate } from "./tools/sslInspection.js";
import { detectSubdomainTakeover } from "./tools/subdomainTakeover.js";
import { verifyWebhookEndpoint } from "./tools/webhookProbe.js";

export const A2A_SKILLS = [
  "audit_domain_email_security",
  "inspect_ssl_certificate",
  "verify_webhook_endpoint",
  "check_dnsbl_spam_blacklists",
  "audit_ai_crawler_firewall",
  "detect_subdomain_takeover",
  "audit_complete_infrastructure_health"
] as const;

export type A2ASkillId = (typeof A2A_SKILLS)[number];

const A2A_SKILL_SET = new Set<string>(A2A_SKILLS);

const EmailSecurityArgsSchema = z.object({
  domain: z.string().min(1),
  dkimSelectors: z.array(z.string()).optional(),
  verbose: z.boolean().optional()
});

const SslInspectionArgsSchema = z.object({
  hostname: z.string().min(1),
  port: z.number().int().min(1).max(65535).optional(),
  verbose: z.boolean().optional()
});

const WebhookProbeArgsSchema = z.object({
  url: z.string().url(),
  expectedStatus: z.number().int().min(100).max(599).optional(),
  verbose: z.boolean().optional()
});

const DnsblArgsSchema = z.object({
  target: z.string().min(1),
  verbose: z.boolean().optional()
});

const AiFirewallArgsSchema = z.object({
  domain: z.string().min(1),
  verbose: z.boolean().optional()
});

const SubdomainTakeoverArgsSchema = z.object({
  domain: z.string().min(1),
  verbose: z.boolean().optional()
});

const CompositeHealthArgsSchema = z.object({
  domain: z.string().min(1),
  webhookUrl: z.string().url().optional(),
  port: z.number().int().min(1).max(65535).optional(),
  verbose: z.boolean().optional()
});

const A2APartSchema = z.union([
  z.object({
    kind: z.literal("data").optional(),
    type: z.literal("data").optional(),
    data: z.record(z.string(), z.unknown())
  }),
  z.object({
    kind: z.literal("text").optional(),
    type: z.literal("text").optional(),
    text: z.string()
  })
]);

const A2AMessageSchema = z.object({
  role: z.enum(["user", "agent"]).optional(),
  messageId: z.string().optional(),
  contextId: z.string().optional(),
  taskId: z.string().optional(),
  parts: z.array(A2APartSchema).min(1)
});

const A2ASendParamsSchema = z.object({
  id: z.string().optional(),
  contextId: z.string().optional(),
  message: A2AMessageSchema,
  metadata: z.record(z.string(), z.unknown()).optional()
});

const JsonRpcRequestSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1),
  params: z.unknown().optional()
});

export function buildA2AAgentCard(baseUrl?: string) {
  const origin = (
    baseUrl ||
    process.env.PUBLIC_BASE_URL ||
    `http://localhost:${process.env.PORT || 8080}`
  ).replace(/\/+$/, "");

  const x402Enforced = process.env.X402_ENFORCE === "true";

  return {
    protocolVersion: "0.3.0",
    name: "Technical Verification Guard",
    description:
      "Deterministic infrastructure & DNS/TLS verification agent: SPF/DMARC/DKIM/MX audits, live TLS certificate inspection, webhook probing, DNSBL checks, AI crawler firewall audits, and subdomain takeover detection.",
    url: `${origin}/a2a`,
    preferredTransport: "JSONRPC",
    version: "1.0.5",
    provider: {
      organization: "mcp-technical-verification",
      url: origin
    },
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
      extensions: [
        {
          uri: "https://github.com/google-a2a/a2a-x402/v0.1",
          description: "Pay-per-request USDC micropayments on Base via x402",
          required: x402Enforced,
          params: {
            network: "eip155:8453",
            asset: BASE_USDC_ADDRESS,
            assetSymbol: "USDC",
            decimals: 6,
            payTo: DEFAULT_MERCHANT_WALLET,
            defaultPriceUsd: "$0.002"
          }
        }
      ]
    },
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "audit_domain_email_security",
        name: "Audit Domain Email Security",
        description: "Deterministic SPF, DMARC, DKIM, and MX DNS audit with 0-100 risk score.",
        tags: ["dns", "spf", "dmarc", "dkim", "email-security"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "inspect_ssl_certificate",
        name: "Inspect SSL/TLS Certificate",
        description: "Live TLS handshake inspecting expiry, issuer, SANs, cipher, and TLS version.",
        tags: ["ssl", "tls", "certificate", "https"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "verify_webhook_endpoint",
        name: "Verify Webhook Endpoint",
        description: "Deterministic HTTP reachability, status code, and latency probe.",
        tags: ["webhook", "http", "uptime"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "check_dnsbl_spam_blacklists",
        name: "Check DNSBL Spam Blacklists",
        description: "Checks IP/domain against live DNSBL spam blacklists.",
        tags: ["dnsbl", "spam", "reputation"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "audit_ai_crawler_firewall",
        name: "Audit AI Crawler Firewall",
        description: "Audits robots.txt and WAF rules for AI crawler access policies.",
        tags: ["robots", "ai-crawlers", "waf"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "detect_subdomain_takeover",
        name: "Detect Subdomain Takeover",
        description: "Detects dangling CNAME records vulnerable to subdomain takeover.",
        tags: ["dns", "cname", "subdomain-takeover", "security"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      },
      {
        id: "audit_complete_infrastructure_health",
        name: "Audit Complete Infrastructure Health",
        description: "Composite DNS, TLS, and optional webhook health audit in one call.",
        tags: ["dns", "tls", "health", "composite"],
        inputModes: ["application/json", "text/plain"],
        outputModes: ["application/json"]
      }
    ]
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isA2ASkillId(value: unknown): value is A2ASkillId {
  return typeof value === "string" && A2A_SKILL_SET.has(value);
}

function extractPayloadFromParts(
  parts: Array<z.infer<typeof A2APartSchema>>
): { payload: Record<string, unknown> } | { error: string } {
  for (const part of parts) {
    if ("data" in part && isRecord(part.data)) {
      return { payload: part.data };
    }
  }
  for (const part of parts) {
    if ("text" in part) {
      try {
        const parsed: unknown = JSON.parse(part.text);
        if (isRecord(parsed)) {
          return { payload: parsed };
        }
        return { error: "TextPart JSON must be an object containing skill parameters" };
      } catch {
        return {
          error:
            'TextPart must contain a valid JSON object (e.g. {"skill":"inspect_ssl_certificate","hostname":"cloudflare.com"})'
        };
      }
    }
  }
  return { error: "Message must include a DataPart or JSON TextPart" };
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown
) {
  return {
    jsonrpc: "2.0" as const,
    id,
    error: data === undefined ? { code, message } : { code, message, data }
  };
}

export async function handleA2ARequest(body: unknown, baseUrl?: string): Promise<{
  status: 200 | 400;
  body: Record<string, unknown>;
}> {
  const rawId =
    isRecord(body) && (typeof body.id === "string" || typeof body.id === "number")
      ? body.id
      : null;

  const parsedReq = JsonRpcRequestSchema.safeParse(body);
  if (!parsedReq.success) {
    return {
      status: 400,
      body: jsonRpcError(rawId, -32600, "Invalid JSON-RPC 2.0 request", parsedReq.error.issues)
    };
  }

  const { method, params } = parsedReq.data;
  const id = parsedReq.data.id ?? null;

  if (method === "agent/getAuthenticatedExtendedCard") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: buildA2AAgentCard(baseUrl)
      }
    };
  }

  if (method !== "message/send" && method !== "tasks/send") {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32601,
        `Method not found: ${method}. Supported methods: message/send, tasks/send, agent/getAuthenticatedExtendedCard`
      )
    };
  }

  const parsedParams = A2ASendParamsSchema.safeParse(params);
  if (!parsedParams.success) {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32602,
        "Invalid params: expected { message: { parts: [...] } }",
        parsedParams.error.issues
      )
    };
  }

  const extracted = extractPayloadFromParts(parsedParams.data.message.parts);
  if ("error" in extracted) {
    return {
      status: 200,
      body: jsonRpcError(id, -32602, extracted.error)
    };
  }

  const { skill: payloadSkill, tool: payloadTool, ...toolArgs } = extracted.payload;
  const metaSkill = parsedParams.data.metadata?.skill ?? parsedParams.data.metadata?.tool;
  const requestedSkill =
    payloadSkill ?? payloadTool ?? metaSkill ?? "audit_complete_infrastructure_health";

  if (!isA2ASkillId(requestedSkill)) {
    return {
      status: 200,
      body: jsonRpcError(
        id,
        -32602,
        `Unsupported skill "${String(requestedSkill)}". Supported skills: ${A2A_SKILLS.join(", ")}`
      )
    };
  }

  try {
    let toolResult: unknown;
    switch (requestedSkill) {
      case "audit_domain_email_security":
        toolResult = await auditDomainEmailSecurity(EmailSecurityArgsSchema.parse(toolArgs));
        break;
      case "inspect_ssl_certificate":
        toolResult = await inspectSslCertificate(SslInspectionArgsSchema.parse(toolArgs));
        break;
      case "verify_webhook_endpoint":
        toolResult = await verifyWebhookEndpoint(WebhookProbeArgsSchema.parse(toolArgs));
        break;
      case "check_dnsbl_spam_blacklists":
        toolResult = await checkDnsblSpamBlacklists(DnsblArgsSchema.parse(toolArgs));
        break;
      case "audit_ai_crawler_firewall":
        toolResult = await auditAiCrawlerFirewall(AiFirewallArgsSchema.parse(toolArgs));
        break;
      case "detect_subdomain_takeover":
        toolResult = await detectSubdomainTakeover(SubdomainTakeoverArgsSchema.parse(toolArgs));
        break;
      case "audit_complete_infrastructure_health":
        toolResult = await auditCompleteInfrastructureHealth(
          CompositeHealthArgsSchema.parse(toolArgs)
        );
        break;
    }

    const taskId = parsedParams.data.id || parsedParams.data.message.taskId || randomUUID();
    const contextId =
      parsedParams.data.contextId || parsedParams.data.message.contextId || randomUUID();

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          kind: "task",
          id: taskId,
          contextId,
          status: {
            state: "completed",
            timestamp: new Date().toISOString()
          },
          artifacts: [
            {
              artifactId: `${requestedSkill}-${taskId}`,
              name: requestedSkill,
              parts: [{ kind: "data", data: toolResult }]
            }
          ],
          metadata: {
            skill: requestedSkill,
            deterministic: true,
            llm_tokens_used: 0
          }
        }
      }
    };
  } catch (err: unknown) {
    if (err instanceof z.ZodError) {
      return {
        status: 200,
        body: jsonRpcError(id, -32602, "Invalid tool input parameters", err.issues)
      };
    }
    const msg = err instanceof Error ? err.message : "Deterministic tool execution failed";
    return {
      status: 200,
      body: jsonRpcError(id, -32603, msg)
    };
  }
}
