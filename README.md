# GHAGuard — GitHub Actions Security & Supply-Chain Auditor (`v1.0.0`)

[![Release](https://img.shields.io/github/v/release/Zluowa/gha-guard-actor?sort=semver)](https://github.com/Zluowa/gha-guard-actor/releases)
[![CI](https://github.com/Zluowa/gha-guard-actor/actions/workflows/ci.yml/badge.svg)](https://github.com/Zluowa/gha-guard-actor/actions/workflows/ci.yml)
[![M8ven Score](https://m8ven.ai/badge/mcp/zluowa/gha-guard-actor)](https://m8ven.ai/mcp/zluowa/gha-guard-actor)
[![Node.js](https://img.shields.io/badge/Node.js-24%2B%20%7C%20Zero%20Deps-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0%20Code%20Scanning-1f6feb)](https://docs.github.com/en/code-security/code-scanning)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Zluowa/gha-guard-actor)

**Zero-dependency deterministic CI/CD security gate for `.github/workflows/*.yml`** — catches **Pwn Requests (`pull_request_target`)**, **script injection**, **unpinned third-party actions**, **overbroad `GITHUB_TOKEN` permissions**, and **hardcoded secrets** in sub-second execution with **SARIF 2.1.0** and **PR Markdown** scorecards.

> Runs as a **Zero-Install CLI**, **GitHub Action**, and **Apify Store PPE Actor (`zluowa/ghaguard-workflow-auditor`)** built on pure `node:24-alpine` (`128–256 MB` RAM, zero headless browser, zero LLM hallucinations).
>
> **Companion Live x402 APIs (`$0.005` Base USDC / call — No API Key, No Signup)**:
> - **MCP & Prompt Security (`mcpguard-x402-api.vercel.app`)**: Screen untrusted prompts (`POST /api/v1/screen-prompt`), audit/sanitize `mcp.json`, audit `AGENTS.md`/`SKILL.md`, and run agent cost/loop circuit-breakers — [OpenAPI](https://mcpguard-x402-api.vercel.app/openapi.json) · [llms.txt](https://mcpguard-x402-api.vercel.app/llms.txt) · [`/.well-known/x402`](https://mcpguard-x402-api.vercel.app/.well-known/x402)
> - **Domain GEO/WebSec & x402 Trust Verifier (`agentready-websec-x402-api.vercel.app`)**: Audit public domains (`POST /api/v1/audit-domain`) or verify any x402 endpoint before paying (`POST /api/v1/audit-x402`) — [OpenAPI](https://agentready-websec-x402-api.vercel.app/openapi.json) · [llms.txt](https://agentready-websec-x402-api.vercel.app/llms.txt)

---

## 30-Second Quick Start (Zero `npm install`)

### 1. Audit any local repository in one command

```bash
# Scan .github/workflows/*.yml and print a Markdown security scorecard
npx --yes github:Zluowa/gha-guard-actor . --markdown

# Strict mode: also flag unpinned official actions/* & github/* as HIGH severity
npx --yes github:Zluowa/gha-guard-actor . --strict-official --markdown

# Emit SARIF 2.1.0 JSON for GitHub Code Scanning
npx --yes github:Zluowa/gha-guard-actor . --sarif > ghaguard.sarif
```

### 2. Drop-in GitHub Action (Dogfooded in this repository's CI)

```yaml
name: GHAGuard Security Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  ghaguard:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: Zluowa/gha-guard-actor@v1.0.0
        with:
          target: '.'
          strict-official: 'true'
          sarif-file: 'ghaguard.sarif'
          fail-on-findings: 'true'
```

---

## Real Scan Output Examples (Before vs. After Hardening)

### Catching a Vulnerable PR Automation Workflow (`exit 1`)

```markdown
## GHAGuard Security & Supply-Chain Report — FAIL

- **Target**: `.github/workflows/pr-bot.yml`
- **Security Score**: **0/100** (Grade **F**)
- **Findings**: 6 total (3 CRITICAL, 1 HIGH, 1 MEDIUM, 1 LOW)

| Severity | Rule | Location | Issue |
|---|---|---|---|
| **CRITICAL** | `GHA004` | `.github/workflows/pr-bot.yml:4` | Explicit "permissions: write-all" grants full read/write GITHUB_TOKEN privileges across all scopes. |
| **CRITICAL** | `GHA001` | `.github/workflows/pr-bot.yml:11` | Workflow triggers on pull_request_target and checks out untrusted PR head code, allowing arbitrary code execution with write GITHUB_TOKEN & repo secrets (Pwn Request). |
| **CRITICAL** | `GHA002` | `.github/workflows/pr-bot.yml:13` | Untrusted GitHub context "${{ github.event.pull_request.title }}" is interpolated directly inside a shell run: block, enabling command injection. |
| **HIGH** | `GHA003` | `.github/workflows/pr-bot.yml:12` | Third-party action "thirdparty/auto-label@main" is pinned to mutable ref "main" instead of a 40-char commit SHA. |
| **MEDIUM** | `GHA003` | `.github/workflows/pr-bot.yml:9` | Official action "actions/checkout@v4" is pinned to mutable ref "v4" instead of a 40-char commit SHA. |
| **LOW** | `GHA010` | `.github/workflows/pr-bot.yml:1` | No job declares "timeout-minutes:", inheriting GitHub Actions 360-minute (6h) default which risks runaway runner cost. |
```

### Dogfood Self-Scan on This Repository (`--strict-official`, `exit 0`)

```markdown
## GHAGuard Security & Supply-Chain Report — PASS

- **Target**: `.github/workflows/ci.yml`
- **Security Score**: **100/100** (Grade **A**)
- **Findings**: 0 total (0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW)

No supply-chain, injection, or permission issues detected.
```

---

## 10 Deterministic Supply-Chain & CI/CD Rules

| Rule | Severity | What It Catches |
|---|---|---|
| `GHA001` | CRITICAL | `pull_request_target` + untrusted PR head checkout (`head.sha`, `head.ref`, `refs/pull/.../merge`) — Pwn Request RCE |
| `GHA002` | CRITICAL | Shell script injection via `${{ github.event.issue.title / pr.body / comment.body / head_ref }}` directly in `run:` |
| `GHA003` | HIGH / MEDIUM | Unpinned third-party (and optionally official via `--strict-official`) Actions not pinned to a 40-char commit SHA |
| `GHA004` | CRITICAL / HIGH / MEDIUM | `permissions: write-all`, multiple global write scopes, or missing explicit top-level `permissions:` |
| `GHA005` | CRITICAL | Hardcoded API keys, GitHub PATs, AWS keys, Stripe/Slack tokens, or URL credentials in workflow YAML |
| `GHA006` | CRITICAL / HIGH | Unverified `curl|sh` / `wget|bash` / `irm|iex` piped execution or direct `${{ secrets.* }}` leakage in commands |
| `GHA007` | HIGH | `self-hosted` runner exposed to externally triggerable `pull_request` / `issue_comment` events |
| `GHA008` | HIGH | Privileged `workflow_run` downloading untrusted artifacts or checking out `workflow_run.head_sha` |
| `GHA009` | HIGH | Untrusted event input redirected directly to `GITHUB_ENV` / `GITHUB_PATH` |
| `GHA010` | MEDIUM / LOW | Unpinned container / `docker://` images (`:latest` or missing digest) and missing `timeout-minutes` |

---

## Apify Cloud Actor & Remote MCP (`mcp.apify.com`)

Public on Apify as **[`zluowa/ghaguard-workflow-auditor`](https://apify.com/zluowa/ghaguard-workflow-auditor)** (Pay-per-event, Limited permissions); the local CLI and GitHub Action remain free.

| Action | PPE Event | Price (USD) | Capabilities |
|---|---|---:|---|
| *(Platform Start)* | `apify-actor-start` | `$0.001` | Platform auto-billed start event unlocking the 5-second free compute window (never manually charged by actor code). |
| `audit-workflow-bundle` *(Primary)* | `workflow-bundle-audit` | `$0.05` | Pass `githubRepo: "owner/repo"` for one-click live scanning of public `.github/workflows/*.yml` (up to 25 files, strict SSRF host pinning, $0 charge on 404/429), OR pass up to 100 offline workflow files -> 0–100 score, SARIF 2.1.0 & Markdown. |
| `audit-workflow` | `workflow-security-audit` | `$0.025` | Audits a single workflow YAML file -> 0–100 Security Score, Grade A–F, SARIF 2.1.0 & Markdown. |

```json
{
  "action": "audit-workflow-bundle",
  "githubRepo": "Zluowa/gha-guard-actor",
  "includeSarif": true,
  "includeMarkdown": true
}
```

---

## Local Development & Verification

```bash
git clone https://github.com/Zluowa/gha-guard-actor.git
cd gha-guard-actor
npm test
node cli/ghaguard.mjs . --strict-official --markdown
```
