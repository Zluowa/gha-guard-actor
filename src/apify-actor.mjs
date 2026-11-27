#!/usr/bin/env node
/**
 * apify-actor.mjs — Zero-Dependency Apify Pay-Per-Event (PPE) Actor Entrypoint for GHAGuard (v1.0.0)
 *
 * Security & billing guarantees:
 *  - Hard 1 MiB input byte limit and 100-workflow bundle cap checked BEFORE parsing or charging
 *  - Full validation and deterministic audit run BEFORE Actor.charge() -> 0 false charges on bad input
 *  - Never manually charges synthetic platform start event; accounts for PLATFORM_START_CHARGE_USD ($0.001)
 *    against ACTOR_MAX_TOTAL_CHARGE_USD / APIFY_MAX_TOTAL_CHARGE_USD before calling /charge
 *  - Deterministic `idempotency-key` header prevents double billing
 *  - Pure Node.js 24 built-in fetch + node:crypto + node:fs (zero external npm dependencies)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUDITOR_VERSION,
  auditWorkflowText,
  auditWorkflowBundle,
  workflowReportToSarif,
  workflowReportToMarkdown,
} from './workflow-auditor.mjs';

export const ACTOR_VERSION = AUDITOR_VERSION;
export const MAX_INPUT_BYTES = 1024 * 1024; // 1 MiB
export const MAX_BUNDLE_FILES = 100;
export const MAX_GITHUB_WORKFLOW_FILES = 25;
export const MAX_GITHUB_SINGLE_FILE_BYTES = 256 * 1024; // 256 KiB
export const GITHUB_FETCH_TIMEOUT_MS = 4000;
export const PLATFORM_START_CHARGE_USD = 0.001;

const GITHUB_SLUG_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const GITHUB_REF_RE = /^[A-Za-z0-9._/@-]{1,120}$/;

/**
 * Strictly parses an owner/repo slug or https://github.com/owner/repo(.git)? URL.
 * Rejects any non-GitHub host, path traversal, or SSRF payload.
 */
export function parseGitHubRepoSpec(rawRepo) {
  if (typeof rawRepo !== 'string' || !rawRepo.trim()) {
    throw new ActorInputError('Parameter "githubRepo" must be a non-empty "owner/repo" string or GitHub URL.');
  }
  const trimmed = rawRepo.trim().replace(/\/+$/, '');
  let slug = trimmed;
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new ActorInputError(`Invalid GitHub URL in "githubRepo": "${rawRepo}".`, 'INVALID_GITHUB_REPO', 400);
    }
    if (parsed.protocol !== 'https:' || (parsed.hostname !== 'github.com' && parsed.hostname !== 'www.github.com')) {
      throw new ActorInputError(
        `SSRF protection: "githubRepo" URL host must be https://github.com (got "${parsed.hostname}").`,
        'SSRF_HOST_BLOCKED',
        400
      );
    }
    const parts = parsed.pathname.split('/').filter(Boolean);
    if (parts.length < 2) {
      throw new ActorInputError(`GitHub URL must include owner/repo: "${rawRepo}".`, 'INVALID_GITHUB_REPO', 400);
    }
    slug = `${parts[0]}/${parts[1].replace(/\.git$/i, '')}`;
  } else {
    slug = trimmed.replace(/\.git$/i, '');
  }
  if (!GITHUB_SLUG_RE.test(slug) || slug.includes('..')) {
    throw new ActorInputError(
      `Invalid "githubRepo" format "${rawRepo}". Expected "owner/repo" or "https://github.com/owner/repo".`,
      'INVALID_GITHUB_REPO',
      400
    );
  }
  const [owner, repo] = slug.split('/');
  return { owner, repo, slug };
}

/**
 * Fetches .github/workflows/*.{yml,yaml} from a public GitHub repository with strict SSRF pinning,
 * file/size caps, and timeouts. Throws ActorInputError on 404/403/429/empty so NO billing event fires.
 */
export async function fetchPublicRepoWorkflows(
  githubRepo,
  { ref = '', fetchImpl = globalThis.fetch, githubToken = '' } = {}
) {
  const { owner, repo, slug } = parseGitHubRepoSpec(githubRepo);
  let refQuery = '';
  if (ref !== undefined && ref !== null && String(ref).trim() !== '') {
    const cleanRef = String(ref).trim();
    if (!GITHUB_REF_RE.test(cleanRef) || cleanRef.includes('..')) {
      throw new ActorInputError(`Invalid "githubRef": "${cleanRef}".`, 'INVALID_GITHUB_REF', 400);
    }
    refQuery = `?ref=${encodeURIComponent(cleanRef)}`;
  }

  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': `ghaguard-apify-actor/${ACTOR_VERSION}`,
    ...(githubToken ? { Authorization: `Bearer ${githubToken}` } : {}),
  };

  const listUrl = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/.github/workflows${refQuery}`;
  let listResp;
  try {
    listResp = await fetchImpl(listUrl, {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(GITHUB_FETCH_TIMEOUT_MS),
    });
  } catch (err) {
    throw new ActorInputError(
      `Failed to fetch GitHub workflows list for "${slug}": ${err.message}`,
      'GITHUB_FETCH_FAILED',
      502
    );
  }

  if (listResp.status === 404) {
    throw new ActorInputError(
      `Repository "${slug}" or its .github/workflows directory was not found (HTTP 404).`,
      'GITHUB_WORKFLOWS_NOT_FOUND',
      404
    );
  }
  if (listResp.status === 403 || listResp.status === 429) {
    throw new ActorInputError(
      `GitHub API rate limit or access denied for "${slug}" (HTTP ${listResp.status}).`,
      'GITHUB_RATE_LIMITED',
      429
    );
  }
  if (!listResp.ok) {
    throw new ActorInputError(
      `GitHub API returned HTTP ${listResp.status} while listing workflows for "${slug}".`,
      'GITHUB_FETCH_FAILED',
      502
    );
  }

  let entries;
  try {
    entries = await listResp.json();
  } catch {
    throw new ActorInputError(`Invalid JSON returned by GitHub API for "${slug}".`, 'GITHUB_FETCH_FAILED', 502);
  }
  if (!Array.isArray(entries)) {
    throw new ActorInputError(`No workflow directory listing returned for "${slug}".`, 'GITHUB_WORKFLOWS_NOT_FOUND', 404);
  }

  const ymlFiles = entries
    .filter((e) => e && e.type === 'file' && typeof e.name === 'string' && /\.ya?ml$/i.test(e.name))
    .slice(0, MAX_GITHUB_WORKFLOW_FILES);

  if (ymlFiles.length === 0) {
    throw new ActorInputError(
      `Repository "${slug}" has no .yml/.yaml files inside .github/workflows.`,
      'GITHUB_NO_WORKFLOWS',
      404
    );
  }

  const workflows = [];
  let totalBytes = 0;
  for (const entry of ymlFiles) {
    const dlUrl = entry.download_url;
    if (typeof dlUrl !== 'string') continue;
    let parsedDl;
    try {
      parsedDl = new URL(dlUrl);
    } catch {
      continue;
    }
    // Strict SSRF host pinning: ONLY allow raw.githubusercontent.com for file download
    if (parsedDl.protocol !== 'https:' || parsedDl.hostname !== 'raw.githubusercontent.com') {
      throw new ActorInputError(
        `SSRF protection: blocked non-GitHub download host "${parsedDl.hostname}".`,
        'SSRF_HOST_BLOCKED',
        400
      );
    }
    if (typeof entry.size === 'number' && entry.size > MAX_GITHUB_SINGLE_FILE_BYTES) {
      throw new ActorInputError(
        `Workflow file "${entry.path || entry.name}" exceeds 256 KiB single-file limit.`,
        'GITHUB_FILE_TOO_LARGE',
        413
      );
    }
    let fileResp;
    try {
      fileResp = await fetchImpl(dlUrl, {
        method: 'GET',
        headers: { 'User-Agent': `ghaguard-apify-actor/${ACTOR_VERSION}` },
        redirect: 'error',
        signal: AbortSignal.timeout(GITHUB_FETCH_TIMEOUT_MS),
      });
    } catch (err) {
      throw new ActorInputError(
        `Failed to download workflow "${entry.name}" from "${slug}": ${err.message}`,
        'GITHUB_FETCH_FAILED',
        502
      );
    }
    if (!fileResp.ok) {
      throw new ActorInputError(
        `Failed to download workflow "${entry.name}" (HTTP ${fileResp.status}).`,
        'GITHUB_FETCH_FAILED',
        502
      );
    }
    const content = await fileResp.text();
    const byteLen = Buffer.byteLength(content, 'utf8');
    if (byteLen > MAX_GITHUB_SINGLE_FILE_BYTES) {
      throw new ActorInputError(
        `Workflow file "${entry.path || entry.name}" exceeds 256 KiB limit.`,
        'GITHUB_FILE_TOO_LARGE',
        413
      );
    }
    totalBytes += byteLen;
    if (totalBytes > MAX_INPUT_BYTES) {
      throw new ActorInputError(
        `Combined downloaded workflows from "${slug}" exceed 1 MiB limit.`,
        'INPUT_TOO_LARGE',
        413
      );
    }
    workflows.push({ path: entry.path || `.github/workflows/${entry.name}`, content });
  }

  if (workflows.length === 0) {
    throw new ActorInputError(`No readable workflow files downloaded from "${slug}".`, 'GITHUB_NO_WORKFLOWS', 404);
  }

  return { slug, workflows, totalBytes };
}

export const PPE_EVENTS = Object.freeze({
  'audit-workflow': Object.freeze({
    eventName: 'workflow-security-audit',
    eventPriceUsd: 0.025,
  }),
  'audit-workflow-bundle': Object.freeze({
    eventName: 'workflow-bundle-audit',
    eventPriceUsd: 0.05,
  }),
});

export const SUPPORTED_ACTIONS = Object.freeze(Object.keys(PPE_EVENTS));

export class ActorInputError extends Error {
  constructor(message, code = 'INVALID_INPUT', statusCode = 400) {
    super(message);
    this.name = 'ActorInputError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class ActorBudgetError extends Error {
  constructor(message, requiredUsd, maxTotalChargeUsd) {
    super(message);
    this.name = 'ActorBudgetError';
    this.code = 'MAX_TOTAL_CHARGE_EXCEEDED';
    this.statusCode = 402;
    this.requiredUsd = requiredUsd;
    this.maxTotalChargeUsd = maxTotalChargeUsd;
  }
}

export class ActorChargeError extends Error {
  constructor(message, statusCode = 502, responseBody = null) {
    super(message);
    this.name = 'ActorChargeError';
    this.code = 'CHARGE_FAILED';
    this.statusCode = statusCode;
    this.responseBody = responseBody;
  }
}

function assertBoundedBytes(rawStringOrObj) {
  const serialized =
    typeof rawStringOrObj === 'string' ? rawStringOrObj : JSON.stringify(rawStringOrObj ?? null);
  const bytes = Buffer.byteLength(serialized, 'utf8');
  if (bytes > MAX_INPUT_BYTES) {
    throw new ActorInputError(
      `Actor input exceeds 1 MiB limit (${bytes} > ${MAX_INPUT_BYTES} bytes).`,
      'INPUT_TOO_LARGE',
      413
    );
  }
  return { serialized, bytes };
}

export function executeWorkflowAuditAction(rawInput) {
  const { serialized, bytes } = assertBoundedBytes(rawInput);

  let input = rawInput;
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) throw new ActorInputError('Actor input JSON is empty.');
    try {
      input = JSON.parse(trimmed);
    } catch (err) {
      throw new ActorInputError(`Invalid Actor input JSON: ${err.message}`);
    }
  }

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ActorInputError('Actor input must be a non-null JSON object.');
  }

  const action = String(input.action || '').trim();
  if (!Object.prototype.hasOwnProperty.call(PPE_EVENTS, action)) {
    throw new ActorInputError(
      `Unsupported or missing "action": "${action}". Supported actions: ${SUPPORTED_ACTIONS.join(', ')}.`
    );
  }

  const eventMeta = PPE_EVENTS[action];
  const startedAt = Date.now();
  const inputHash = crypto.createHash('sha256').update(serialized).digest('hex').slice(0, 16);
  const strictOfficialPinning = Boolean(input.strictOfficialPinning);
  const includeSarif = input.includeSarif !== false;
  const includeMarkdown = input.includeMarkdown !== false;

  if (action === 'audit-workflow') {
    const yaml = input.workflowContent ?? input.content;
    if (typeof yaml !== 'string' || yaml.trim().length === 0) {
      throw new ActorInputError('Action "audit-workflow" requires non-empty UTF-8 string "workflowContent".');
    }
    const fileName = String(input.fileName || '.github/workflows/ci.yml');
    let report;
    try {
      report = auditWorkflowText(yaml, fileName, { strictOfficialPinning });
    } catch (err) {
      throw new ActorInputError(err.message);
    }
    const durationMs = Math.max(1, Date.now() - startedAt);
    return {
      eventMeta,
      inputHash,
      inputBytes: bytes,
      item: {
        schemaVersion: 1,
        service: 'ghaguard-workflow-auditor',
        version: ACTOR_VERSION,
        action,
        target: fileName,
        passed: report.passed,
        securityScore: report.securityScore,
        grade: report.grade,
        findingCount: report.summary.total,
        summary: report.summary,
        durationMs,
        report,
        ...(includeSarif ? { sarif: workflowReportToSarif(report) } : {}),
        ...(includeMarkdown ? { markdown: workflowReportToMarkdown(report) } : {}),
      },
    };
  }

  // action === 'audit-workflow-bundle'
  if (!Array.isArray(input.workflows) || input.workflows.length === 0) {
    throw new ActorInputError('Action "audit-workflow-bundle" requires a non-empty "workflows" array.');
  }
  if (input.workflows.length > MAX_BUNDLE_FILES) {
    throw new ActorInputError(
      `Workflow bundle exceeds limit (${input.workflows.length} > ${MAX_BUNDLE_FILES} files).`,
      'BUNDLE_TOO_MANY_FILES',
      413
    );
  }
  for (let i = 0; i < input.workflows.length; i++) {
    const wf = input.workflows[i];
    if (!wf || typeof wf !== 'object' || typeof wf.content !== 'string' || wf.content.trim().length === 0) {
      throw new ActorInputError(`workflows[${i}] must be an object with non-empty string "content".`);
    }
  }

  const targetName = String(input.targetName || 'github-workflows-bundle');
  let report;
  try {
    report = auditWorkflowBundle({
      workflows: input.workflows,
      targetName,
      strictOfficialPinning,
    });
  } catch (err) {
    throw new ActorInputError(err.message);
  }
  const durationMs = Math.max(1, Date.now() - startedAt);

  return {
    eventMeta,
    inputHash,
    inputBytes: bytes,
    item: {
      schemaVersion: 1,
      service: 'ghaguard-workflow-auditor',
      version: ACTOR_VERSION,
      action,
      target: targetName,
      workflowCount: report.workflowCount,
      passed: report.passed,
      securityScore: report.securityScore,
      grade: report.grade,
      findingCount: report.summary.total,
      summary: report.summary,
      durationMs,
      report,
      ...(includeSarif ? { sarif: workflowReportToSarif(report) } : {}),
      ...(includeMarkdown ? { markdown: workflowReportToMarkdown(report) } : {}),
    },
  };
}

export function resolveMaxTotalChargeUsd(env = process.env) {
  const raw = env?.ACTOR_MAX_TOTAL_CHARGE_USD ?? env?.APIFY_MAX_TOTAL_CHARGE_USD;
  if (raw === undefined || raw === null || raw === '') return null;
  const num = Number(raw);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

export function resolvePriorChargedUsd(env = process.env) {
  const raw = env?.ACTOR_CHARGED_USD ?? env?.APIFY_CHARGED_USD;
  if (raw !== undefined && raw !== null && raw !== '') {
    const num = Number(raw);
    if (Number.isFinite(num) && num >= 0) return num;
  }
  return PLATFORM_START_CHARGE_USD;
}

export function createApifyRuntimeClient({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const apiBase = String(env.APIFY_API_BASE_URL || 'https://api.apify.com').replace(/\/+$/, '');
  const token = env.APIFY_TOKEN || '';
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || '';
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || env.ACTOR_DEFAULT_DATASET_ID || '';
  const kvStoreId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || env.ACTOR_DEFAULT_KEY_VALUE_STORE_ID || '';
  const inputKey = env.APIFY_INPUT_KEY || env.ACTOR_INPUT_KEY || 'INPUT';
  const isAtHome = env.APIFY_IS_AT_HOME === '1' || Boolean(token && runId);
  const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};

  return {
    isAtHome,
    runId,
    datasetId,
    kvStoreId,
    inputKey,

    async getInput() {
      if (!isAtHome || !kvStoreId) return null;
      const url = `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvStoreId)}/records/${encodeURIComponent(inputKey)}`;
      const resp = await fetchImpl(url, { method: 'GET', headers: authHeaders });
      if (resp.status === 404) {
        throw new ActorInputError(`Input record "${inputKey}" not found in key-value store.`, 'MISSING_INPUT', 400);
      }
      if (!resp.ok) throw new Error(`Failed to fetch Apify input (HTTP ${resp.status})`);
      const rawText = await resp.text();
      assertBoundedBytes(rawText);
      return rawText;
    },

    async charge({ eventName, count = 1, idempotencyKey }) {
      if (!isAtHome) {
        return { charged: true, mode: 'local-dry-run', eventName, count, idempotencyKey };
      }
      if (!token || !runId) {
        throw new ActorChargeError('Missing APIFY_TOKEN or APIFY_ACTOR_RUN_ID for live PPE charge.', 500);
      }
      const url = `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`;
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          ...authHeaders,
          'Content-Type': 'application/json',
          'idempotency-key': idempotencyKey,
        },
        body: JSON.stringify({ eventName, count }),
      });
      let body = null;
      try {
        body = await resp.json();
      } catch {
        body = null;
      }
      if (!resp.ok) {
        throw new ActorChargeError(
          body?.error?.message || `Apify charge API failed for "${eventName}" (HTTP ${resp.status})`,
          resp.status,
          body
        );
      }
      return { charged: true, mode: 'apify-live', eventName, count, idempotencyKey, apiResponse: body };
    },

    async pushDatasetItem(item) {
      if (!isAtHome || !datasetId) return { pushed: false, mode: 'local-dry-run' };
      const url = `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`;
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify([item]),
      });
      if (!resp.ok) throw new Error(`Failed to push item to Apify dataset (HTTP ${resp.status})`);
      return { pushed: true, mode: 'apify-live', datasetId };
    },

    async setOutput(item) {
      if (!isAtHome || !kvStoreId) return { saved: false, mode: 'local-dry-run' };
      const url = `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvStoreId)}/records/OUTPUT`;
      const resp = await fetchImpl(url, {
        method: 'PUT',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify(item),
      });
      if (!resp.ok) throw new Error(`Failed to save OUTPUT to Apify KV store (HTTP ${resp.status})`);
      return { saved: true, mode: 'apify-live', kvStoreId };
    },
  };
}

export async function runApifyActor({ input, env = process.env, fetchImpl = globalThis.fetch, client = null } = {}) {
  const runtime = client || createApifyRuntimeClient({ env, fetchImpl });
  const rawInput = input !== undefined ? input : await runtime.getInput();

  // If action=audit-workflow-bundle provides githubRepo (without pre-supplied offline workflows),
  // fetch public .github/workflows/*.{yml,yaml} live BEFORE deterministic audit and BEFORE any billing call.
  let preparedInput = rawInput;
  let scannedRepoSlug = null;
  {
    const { bytes } = assertBoundedBytes(rawInput);
    let parsedObj = rawInput;
    if (typeof rawInput === 'string') {
      const trimmed = rawInput.trim();
      if (!trimmed) throw new ActorInputError('Actor input JSON is empty.');
      try {
        parsedObj = JSON.parse(trimmed);
      } catch (err) {
        throw new ActorInputError(`Invalid Actor input JSON: ${err.message}`);
      }
    }
    if (
      parsedObj &&
      typeof parsedObj === 'object' &&
      !Array.isArray(parsedObj) &&
      String(parsedObj.action || '').trim() === 'audit-workflow-bundle' &&
      parsedObj.githubRepo &&
      (!Array.isArray(parsedObj.workflows) || parsedObj.workflows.length === 0)
    ) {
      const fetched = await fetchPublicRepoWorkflows(parsedObj.githubRepo, {
        ref: parsedObj.githubRef,
        fetchImpl,
        githubToken: env.GITHUB_TOKEN || '',
      });
      scannedRepoSlug = fetched.slug;
      preparedInput = {
        ...parsedObj,
        targetName: parsedObj.targetName || fetched.slug,
        workflows: fetched.workflows,
      };
    } else if (bytes > MAX_INPUT_BYTES) {
      throw new ActorInputError('Actor input exceeds 1 MiB limit.', 'INPUT_TOO_LARGE', 413);
    }
  }

  const { eventMeta, inputHash, inputBytes, item } = executeWorkflowAuditAction(preparedInput);

  const maxTotalChargeUsd = resolveMaxTotalChargeUsd(env);
  const priorChargedUsd = resolvePriorChargedUsd(env);
  const projectedTotalUsd = Math.round((priorChargedUsd + eventMeta.eventPriceUsd) * 1_000_000) / 1_000_000;
  if (maxTotalChargeUsd !== null && projectedTotalUsd > maxTotalChargeUsd + 1e-9) {
    throw new ActorBudgetError(
      `Projected run charge $${projectedTotalUsd} USD (prior/start $${priorChargedUsd} + "${eventMeta.eventName}" $${eventMeta.eventPriceUsd}) exceeds max total charge limit ($${maxTotalChargeUsd} USD).`,
      projectedTotalUsd,
      maxTotalChargeUsd
    );
  }

  const runIdPart = runtime.runId || 'local';
  const idempotencyKey = `ghaguard-${runIdPart}-${eventMeta.eventName}-${inputHash}`;
  const chargeReceipt = await runtime.charge({
    eventName: eventMeta.eventName,
    count: 1,
    idempotencyKey,
  });

  const finalItem = {
    ...item,
    ...(scannedRepoSlug ? { githubRepo: scannedRepoSlug, sourceMode: 'github-live-fetch' } : { sourceMode: 'offline-inline' }),
    chargedEvent: eventMeta.eventName,
    chargedUsd: eventMeta.eventPriceUsd,
    platformStartChargeUsd: priorChargedUsd,
    projectedTotalRunUsd: projectedTotalUsd,
    billingMode: chargeReceipt.mode,
    inputBytes,
  };

  await runtime.pushDatasetItem(finalItem);
  await runtime.setOutput(finalItem);

  return { ok: true, item: finalItem, chargeReceipt };
}

function loadLocalInput(argv, env) {
  const jsonIdx = argv.indexOf('--input-json');
  if (jsonIdx !== -1 && argv[jsonIdx + 1] !== undefined) return argv[jsonIdx + 1];
  const fileIdx = argv.indexOf('--input-file');
  if (fileIdx !== -1 && argv[fileIdx + 1]) return fs.readFileSync(path.resolve(argv[fileIdx + 1]), 'utf8');
  if (env.GHAGUARD_ACTOR_INPUT) return env.GHAGUARD_ACTOR_INPUT;
  const storageDir = env.APIFY_LOCAL_STORAGE_DIR || env.CRAWLEE_STORAGE_DIR;
  if (storageDir) {
    const candidate = path.join(storageDir, 'key_value_stores', 'default', 'INPUT.json');
    if (fs.existsSync(candidate)) return fs.readFileSync(candidate, 'utf8');
  }
  return undefined;
}

async function main() {
  const env = process.env;
  const runtime = createApifyRuntimeClient({ env });
  const localInput = runtime.isAtHome ? undefined : loadLocalInput(process.argv.slice(2), env);
  try {
    const result = await runApifyActor({ input: localInput, env, client: runtime });
    const storageDir = env.APIFY_LOCAL_STORAGE_DIR || env.CRAWLEE_STORAGE_DIR;
    if (!runtime.isAtHome && storageDir) {
      const kvDir = path.join(storageDir, 'key_value_stores', 'default');
      const dsDir = path.join(storageDir, 'datasets', 'default');
      fs.mkdirSync(kvDir, { recursive: true });
      fs.mkdirSync(dsDir, { recursive: true });
      fs.writeFileSync(path.join(kvDir, 'OUTPUT.json'), JSON.stringify(result.item, null, 2));
      fs.writeFileSync(path.join(dsDir, '000000001.json'), JSON.stringify(result.item, null, 2));
    }
    process.stdout.write(`${JSON.stringify(result.item, null, 2)}\n`);
  } catch (err) {
    process.stderr.write(
      `${JSON.stringify({ ok: false, error: err.message, code: err.code || 'ACTOR_ERROR', statusCode: err.statusCode || 500, charged: false }, null, 2)}\n`
    );
    process.exitCode = 1;
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await main();
}
