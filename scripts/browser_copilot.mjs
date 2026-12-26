#!/usr/bin/env node
// Single generic AI + Playwright/CDP Browser Co-Pilot for AutoL (`EDSC_BROWSER_COPILOT_CMD`).
//
// Contract (stdin JSON -> stdout BrowserCopilotOutcome JSON):
//   In:  { "tool_id": "...", "portal_url": "https://...", "session_id": "...", "hints": {...} }
//   Out: { "outcome": "needs_human_gate", "human_action_required": "...", "checkpoint_url": "..." }
//     OR { "outcome": "captured", "bearer_token": "...", "base_url": "...", "notes": [...] }
//
// Security invariants:
//   - NEVER attempts CAPTCHA, anti-bot, MFA, or KYC bypasses: immediately pauses at
//     `needs_human_gate` so the operator signs in / solves 2FA in the visible browser window
//     (or falls back to manual `mode: "credentials"` / `browser_copilot_complete`).
//   - Never writes captured secrets to stderr or disk logs; returns them solely in stdout JSON
//     straight to AutoL's KMS-encrypted ConnectorVault.

import fs from "node:fs";

async function readStdinJson() {
  const chunks = [];
  for await (const ch of process.stdin) chunks.push(ch);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) throw new Error("Empty stdin JSON payload");
  return JSON.parse(raw);
}

function outJson(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function detectHumanGate(url, bodyText, title) {
  const hay = `${url}\n${title}\n${bodyText.slice(0, 4000)}`.toLowerCase();
  const patterns = [
    ["CAPTCHA / anti-bot verification detected", /(captcha|turnstile|hcaptcha|recaptcha|verify you are human|are you a robot)/i],
    ["Login or SSO sign-in required", /(\/login|\/signin|\/auth\/login|sign in to|log in to|enter your password|sso sign)/i],
    ["2FA / MFA / Passkey verification required", /(two-factor|2fa|authenticator app|verification code|enter otp|passkey|security key)/i],
    ["Billing / KYC verification required", /(credit card required|billing verification|verify your identity|kyc)/i],
  ];
  for (const [msg, re] of patterns) {
    if (re.test(hay)) return msg;
  }
  return null;
}

async function askLlmNextAction(llmUrl, apiKey, model, goal, snapshotText) {
  const res = await fetch(llmUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0,
      response_format: { type: "json_object" },
      messages: [
        {
          role: "system",
          content:
            "You are a supervised browser co-pilot inside a Developer Portal. Never solve CAPTCHAs, login passwords, or 2FA; if auth is needed reply {\"action\":\"human_gate\",\"reason\":\"...\"}. Otherwise choose {\"action\":\"click_text\",\"text\":\"...\"} or {\"action\":\"captured\",\"token\":\"...\",\"base_url\":\"...\"} or {\"action\":\"done\"}.",
        },
        { role: "user", content: JSON.stringify({ goal, page_excerpt: snapshotText.slice(0, 6000) }) },
      ],
    }),
  });
  if (!res.ok) return null;
  const data = await res.json();
  const text = data?.choices?.[0]?.message?.content;
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function main() {
  const req = await readStdinJson();
  const portalUrl = String(req.portal_url || req.hints?.portal_url || "").trim();
  if (!portalUrl) throw new Error("Missing portal_url");

  let pw;
  try {
    pw = await import("playwright");
  } catch {
    outJson({
      outcome: "needs_human_gate",
      checkpoint_url: portalUrl,
      human_action_required:
        "Playwright package is not installed on PATH; open checkpoint_url manually, generate an API key/token, and finish via browser_copilot_complete or mode=credentials (or install playwright and set EDSC_BROWSER_COPILOT_CMD).",
    });
    return;
  }

  const cdpUrl = (process.env.EDSC_BROWSER_CDP_URL || "").trim();
  const browser = cdpUrl
    ? await pw.chromium.connectOverCDP(cdpUrl)
    : await pw.chromium.launch({ headless: false });

  try {
    const context = browser.contexts()[0] || (await browser.newContext());
    const page = context.pages()[0] || (await context.newPage());
    await page.goto(portalUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });

    const llmUrl = (process.env.EDSC_COPILOT_LLM_URL || "https://api.openai.com/v1/chat/completions").trim();
    const llmKey = (process.env.EDSC_COPILOT_LLM_API_KEY || process.env.OPENAI_API_KEY || "").trim();
    const llmModel = (process.env.EDSC_COPILOT_LLM_MODEL || "gpt-4o-mini").trim();
    const goal = `Navigate ${req.tool_id} developer settings to locate or create an API key / token.`;

    for (let step = 0; step < 6; step++) {
      const url = page.url();
      const title = await page.title().catch(() => "");
      const bodyText = await page.locator("body").innerText({ timeout: 4_000 }).catch(() => "");

      const gateReason = detectHumanGate(url, bodyText, title);
      if (gateReason) {
        outJson({
          outcome: "needs_human_gate",
          checkpoint_url: url,
          human_action_required: `${gateReason} on '${url}'. Complete authentication in the visible browser window and confirm via browser_copilot_complete (or mode=credentials).`,
        });
        return;
      }

      // Check explicit token inputs / reveal fields marked via common portal conventions
      const inputSecret = await page
        .evaluate(() => {
          const selectors = [
            'input[data-testid*="token"]',
            'input[data-testid*="api-key"]',
            'input[aria-label*="API key" i]',
            'input[aria-label*="Token" i]',
            'code[data-testid*="secret"]',
          ];
          for (const sel of selectors) {
            const el = document.querySelector(sel);
            const val = el && ("value" in el ? el.value : el.textContent);
            if (val && typeof val === "string" && val.trim().length >= 16 && !val.includes("•")) {
              return val.trim();
            }
          }
          return null;
        })
        .catch(() => null);

      if (inputSecret) {
        outJson({
          outcome: "captured",
          base_url: req.hints?.base_url || undefined,
          bearer_token: inputSecret,
          notes: [`Captured credential safely from '${url}' via visible Playwright session`],
        });
        return;
      }

      if (llmKey) {
        const plan = await askLlmNextAction(llmUrl, llmKey, llmModel, goal, bodyText);
        if (plan?.action === "human_gate") {
          outJson({
            outcome: "needs_human_gate",
            checkpoint_url: url,
            human_action_required: String(plan.reason || "Human approval required in portal"),
          });
          return;
        }
        if (plan?.action === "captured" && plan.token) {
          outJson({
            outcome: "captured",
            base_url: plan.base_url || req.hints?.base_url || undefined,
            bearer_token: String(plan.token),
            notes: [`AI browser co-pilot extracted token from '${url}'`],
          });
          return;
        }
        if (plan?.action === "click_text" && plan.text) {
          const clicked = await page
            .getByText(String(plan.text), { exact: false })
            .first()
            .click({ timeout: 3_000 })
            .then(() => true)
            .catch(() => false);
          if (clicked) {
            await page.waitForLoadState("domcontentloaded", { timeout: 5_000 }).catch(() => {});
            continue;
          }
        }
      }
      break;
    }

    outJson({
      outcome: "needs_human_gate",
      checkpoint_url: page.url(),
      human_action_required:
        "Co-pilot opened the portal without auto-revealing a new token. Create/copy the API token in the visible window and submit via browser_copilot_complete or mode=credentials.",
    });
  } finally {
    if (!cdpUrl) {
      await browser.close().catch(() => {});
    }
  }
}

main().catch((err) => {
  process.stderr.write(`browser_copilot error: ${err?.message || err}\n`);
  process.exit(1);
});
