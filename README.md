# GHAGuard — GitHub Actions Security & Supply-Chain Auditor (SARIF 2.1.0)

Zero-dependency deterministic CI/CD security gate for **`.github/workflows/*.yml`** files. Built on pure **Node.js 24 Alpine** (no headless browser, no LLM calls, `128–256 MB` RAM, sub-second execution) with **Limited permissions** for automatic discovery on **`mcp.apify.com`**.

## 10 Deterministic Supply-Chain & CI/CD Rules

| Rule | Severity | What It Catches |
|---|---|---|
| `GHA001` | CRITICAL | `pull_request_target` + untrusted PR head checkout (Pwn Request RCE) |
| `GHA002` | CRITICAL | Shell script injection via `${{ github.event.issue.title / pr.body / comment.body / head_ref }}` directly in `run:` |
| `GHA003` | HIGH / MEDIUM | Unpinned third-party (and optionally official) Actions not pinned to a 40-char commit SHA |
| `GHA004` | CRITICAL / HIGH / MEDIUM | `permissions: write-all`, multiple global write scopes, or missing explicit top-level `permissions:` |
| `GHA005` | CRITICAL | Hardcoded API keys, GitHub PATs, AWS keys, Stripe/Slack tokens, or URL credentials in workflow YAML |
| `GHA006` | CRITICAL / HIGH | Unverified `curl|sh` / `wget|bash` / `irm|iex` piped execution or direct `${{ secrets.* }}` leakage in commands |
| `GHA007` | HIGH | `self-hosted` runner exposed to externally triggerable `pull_request` / `issue_comment` events |
| `GHA008` | HIGH | Privileged `workflow_run` downloading untrusted artifacts or checking out `workflow_run.head_sha` |
| `GHA009` | HIGH | Untrusted event input redirected directly to `GITHUB_ENV` / `GITHUB_PATH` |
| `GHA010` | MEDIUM / LOW | Unpinned container / `docker://` images (`:latest` or missing digest) and missing `timeout-minutes` |

## Pay-Per-Event Pricing

| Action | PPE Event | Price (USD) | Capabilities |
|---|---|---:|---|
| *(Platform Start)* | `apify-actor-start` | `$0.001` | Platform auto-billed start event unlocking the 5-second free compute window (never manually charged by actor code). |
| `audit-workflow-bundle` *(Primary)* | `workflow-bundle-audit` | `$0.05` | Pass `githubRepo: "owner/repo"` for one-click live scanning of public `.github/workflows/*.yml` (up to 25 files, strict SSRF host pinning, 0 charge on 404/429), OR pass up to 100 offline workflow files -> unified 0–100 Security Score, Grade A–F, SARIF 2.1.0, and PR Markdown. |
| `audit-workflow` | `workflow-security-audit` | `$0.025` | Audits a single workflow YAML file -> 0–100 Security Score, Grade A–F, SARIF 2.1.0, and PR Markdown. |

*Recommended minimum spending cap (`minimalMaxTotalChargeUsd`): `$0.06`.*

## Example Input (One-Click Public GitHub Repo Scan)

```json
{
  "action": "audit-workflow-bundle",
  "githubRepo": "owner/repo",
  "includeSarif": true,
  "includeMarkdown": true
}
```
