/**
 * workflow-auditor.mjs — Zero-Dependency GitHub Actions Security & Supply-Chain Auditor (v1.0.0)
 *
 * Deterministic static security & supply-chain analysis for `.github/workflows/*.yml|yaml`.
 * Zero external dependencies (Node.js 20+/24).
 */

export const AUDITOR_VERSION = '1.0.0';

const SEVERITY_ORDER = Object.freeze({ CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 });
const SARIF_LEVEL = Object.freeze({ CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' });

export const RULES_CATALOG = Object.freeze({
  GHA001: {
    id: 'GHA001',
    name: 'PullRequestTargetUnsafeCheckout',
    shortDescription: 'pull_request_target checks out untrusted PR head code (Pwn Request RCE)',
    defaultSeverity: 'CRITICAL',
    helpUri: 'https://securitylab.github.com/research/github-actions-preventing-pwn-requests/',
  },
  GHA002: {
    id: 'GHA002',
    name: 'ScriptInjectionUntrustedContext',
    shortDescription: 'Untrusted GitHub event context interpolated directly inside run: shell script',
    defaultSeverity: 'CRITICAL',
    helpUri: 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections',
  },
  GHA003: {
    id: 'GHA003',
    name: 'UnpinnedActionReference',
    shortDescription: 'Action reference is not pinned to a full 40-character commit SHA',
    defaultSeverity: 'HIGH',
    helpUri: 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions',
  },
  GHA004: {
    id: 'GHA004',
    name: 'OverbroadGitHubTokenPermissions',
    shortDescription: 'Workflow grants write-all, overly broad top-level write permissions, or omits explicit least-privilege permissions',
    defaultSeverity: 'HIGH',
    helpUri: 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token',
  },
  GHA005: {
    id: 'GHA005',
    name: 'HardcodedWorkflowSecret',
    shortDescription: 'Hardcoded credential or API token found in workflow YAML instead of secrets context',
    defaultSeverity: 'CRITICAL',
    helpUri: 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions',
  },
  GHA006: {
    id: 'GHA006',
    name: 'UnsafePipedExecOrSecretExfil',
    shortDescription: 'Unverified remote script piped to shell/PowerShell or direct secret leakage in run step',
    defaultSeverity: 'CRITICAL',
    helpUri: 'https://owasp.org/www-project-top-10-ci-cd-security-risks/',
  },
  GHA007: {
    id: 'GHA007',
    name: 'SelfHostedRunnerOnUntrustedTrigger',
    shortDescription: 'Self-hosted runner exposed to untrusted pull_request / issue_comment trigger',
    defaultSeverity: 'HIGH',
    helpUri: 'https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runner-security',
  },
  GHA008: {
    id: 'GHA008',
    name: 'UnsafeWorkflowRunArtifactOrCheckout',
    shortDescription: 'Privileged workflow_run trigger downloads untrusted artifacts or checks out untrusted head SHA',
    defaultSeverity: 'HIGH',
    helpUri: 'https://securitylab.github.com/research/github-actions-preventing-pwn-requests/',
  },
  GHA009: {
    id: 'GHA009',
    name: 'UntrustedGitHubEnvPathInjection',
    shortDescription: 'Untrusted event input written directly to GITHUB_ENV or GITHUB_PATH',
    defaultSeverity: 'HIGH',
    helpUri: 'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions',
  },
  GHA010: {
    id: 'GHA010',
    name: 'UnpinnedContainerOrMissingTimeout',
    shortDescription: 'Unpinned container/docker image (:latest or missing digest) or missing timeout-minutes guardrail',
    defaultSeverity: 'MEDIUM',
    helpUri: 'https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions#jobsjob_idtimeout-minutes',
  },
});

const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\[[^\]]*\]\.page_name|commits\[[^\]]*\]\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|workflow_run\.(head_branch|head_commit\.(message|author\.(email|name))))|github\.head_ref)\b[^}]*\}\}/gi;

const SECRET_PATTERNS = [
  { label: 'Anthropic API key', re: /\bsk-ant-api[0-9a-zA-Z_-]{16,}\b/ },
  { label: 'OpenAI API key', re: /\bsk-(?:proj-)?[a-zA-Z0-9_-]{24,}\b/ },
  { label: 'GitHub Personal Access Token', re: /\b(?:ghp_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{30,})\b/ },
  { label: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe Live Secret Key', re: /\b(?:sk|rk)_live_[a-zA-Z0-9]{16,}\b/ },
  { label: 'Slack Token', re: /\bxox[baprs]-[a-zA-Z0-9-]{16,}\b/ },
  { label: 'Credential embedded in URL', re: /https?:\/\/[^/\s:@$]+:[^/\s@$]{6,}@[^\s'"]+/ },
];

const PIPED_EXEC_PATTERNS = [
  { label: 'curl piped directly to shell/interpreter', re: /\bcurl\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b/i },
  { label: 'wget piped directly to shell/interpreter', re: /\bwget\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b/i },
  { label: 'PowerShell remote script piped to Invoke-Expression (irm/iwr | iex)', re: /\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]*\|\s*(?:iex|Invoke-Expression)\b/i },
];

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function getIndent(line) {
  let n = 0;
  while (n < line.length && line[n] === ' ') n++;
  return n;
}

function parseTriggers(lines) {
  const triggers = new Set();
  let inOnBlock = false;
  let onIndent = -1;
  let triggerKeyIndent = null;

  for (let i = 0; i < lines.length; i++) {
    const clean = stripYamlComment(lines[i]);
    if (!clean.trim()) continue;
    const indent = getIndent(clean);
    const trimmed = clean.trim();

    if (indent === 0) {
      if (/^['"]?on['"]?\s*:/.test(trimmed)) {
        const rest = trimmed.replace(/^['"]?on['"]?\s*:\s*/, '').trim();
        if (rest) {
          inOnBlock = false;
          triggerKeyIndent = null;
          if (rest.startsWith('[')) {
            const inner = rest.replace(/^\[/, '').replace(/\]$/, '');
            for (const part of inner.split(',')) {
              const name = part.trim().replace(/^['"]|['"]$/g, '');
              if (name) triggers.add(name);
            }
          } else if (rest.startsWith('{')) {
            const inner = rest.replace(/^\{/, '').replace(/\}$/, '');
            for (const match of inner.matchAll(/['"]?([a-z0-9_-]+)['"]?\s*:/gi)) {
              if (match[1]) triggers.add(match[1]);
            }
          } else {
            triggers.add(rest.replace(/^['"]|['"]$/g, ''));
          }
        } else {
          inOnBlock = true;
          onIndent = indent;
          triggerKeyIndent = null;
        }
        continue;
      } else {
        inOnBlock = false;
        triggerKeyIndent = null;
      }
    }

    if (inOnBlock && indent > onIndent) {
      if (triggerKeyIndent === null) {
        triggerKeyIndent = indent;
      }
      if (indent !== triggerKeyIndent) continue;
      if (trimmed.startsWith('- ')) {
        const name = trimmed.slice(2).trim().replace(/^['"]|['"]$/g, '');
        if (name) triggers.add(name);
      } else {
        const keyMatch = trimmed.match(/^['"]?([a-z0-9_-]+)['"]?\s*:/i);
        if (keyMatch && keyMatch[1]) {
          triggers.add(keyMatch[1]);
        }
      }
    }
  }
  return triggers;
}

function extractStepBlocks(lines) {
  const steps = [];
  for (let i = 0; i < lines.length; i++) {
    const clean = stripYamlComment(lines[i]);
    const dashMatch = clean.match(/^(\s*)-\s+(.*)$/);
    if (!dashMatch) continue;
    const dashIndent = dashMatch[1].length;
    const blockLines = [
      { line: i + 1, text: `${' '.repeat(dashIndent + 2)}${dashMatch[2]}`, raw: lines[i] },
    ];
    for (let j = i + 1; j < lines.length; j++) {
      const nextClean = stripYamlComment(lines[j]);
      if (!nextClean.trim()) continue;
      if (getIndent(nextClean) <= dashIndent) break;
      blockLines.push({ line: j + 1, text: nextClean, raw: lines[j] });
    }
    steps.push(blockLines);
  }
  return steps;
}

function extractRunBlocks(lines) {
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const clean = stripYamlComment(lines[i]);
    const match = clean.match(/^(\s*)(?:-\s+)?run\s*:\s*(.*)$/);
    if (!match) {
      i++;
      continue;
    }
    const baseIndent = match[1].length + (clean.trimStart().startsWith('- ') ? 2 : 0);
    const rest = match[2].trim();
    if (/^[|>](?:[+-]\d*|\d+[+-]?)?$/.test(rest)) {
      const startLine = i + 1;
      const bodyLines = [];
      let j = i + 1;
      while (j < lines.length) {
        const nextLine = lines[j];
        if (!nextLine.trim()) {
          bodyLines.push({ line: j + 1, text: '' });
          j++;
          continue;
        }
        if (getIndent(nextLine) <= baseIndent) break;
        bodyLines.push({ line: j + 1, text: nextLine });
        j++;
      }
      blocks.push({ startLine, lines: bodyLines });
      i = j;
    } else {
      blocks.push({ startLine: i + 1, lines: [{ line: i + 1, text: rest }] });
      i++;
    }
  }
  return blocks;
}

export function computeSecurityScore(summary) {
  const penalty =
    (summary.critical || 0) * 30 +
    (summary.high || 0) * 15 +
    (summary.medium || 0) * 6 +
    (summary.low || 0) * 2;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = 'A';
  if (score < 50) grade = 'F';
  else if (score < 65) grade = 'D';
  else if (score < 80) grade = 'C';
  else if (score < 92) grade = 'B';
  return { score, grade };
}

function summarizeFindings(findings) {
  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (f.severity === 'CRITICAL') summary.critical++;
    else if (f.severity === 'HIGH') summary.high++;
    else if (f.severity === 'MEDIUM') summary.medium++;
    else summary.low++;
  }
  return summary;
}

/**
 * Audits a single GitHub Actions workflow YAML string deterministically.
 */
export function auditWorkflowText(rawYaml, fileName = '.github/workflows/ci.yml', options = {}) {
  if (typeof rawYaml !== 'string' || rawYaml.trim().length === 0) {
    throw new Error('Workflow YAML content must be a non-empty UTF-8 string.');
  }
  const strictOfficialPinning = Boolean(options.strictOfficialPinning);
  const lines = rawYaml.replace(/\r\n/g, '\n').split('\n');

  // Basic sanity check: must look like a GitHub Actions workflow (contains jobs: or on:)
  const hasWorkflowStructure = lines.some((l) => /^(?:['"]?on['"]?|jobs)\s*:/i.test(stripYamlComment(l).trim()));
  if (!hasWorkflowStructure) {
    throw new Error(`File "${fileName}" does not appear to be a valid GitHub Actions workflow (missing top-level "on:" or "jobs:").`);
  }

  const findings = [];
  const addFinding = (ruleId, severity, line, message, remediation, snippet = '') => {
    findings.push({
      ruleId,
      severity,
      file: fileName,
      line,
      message,
      remediation,
      snippet: snippet.trim().slice(0, 180),
    });
  };

  const triggers = parseTriggers(lines);
  const runBlocks = extractRunBlocks(lines);
  const stepBlocks = extractStepBlocks(lines);

  // --- GHA001: pull_request_target + untrusted checkout (order-independent within step block) ---
  if (triggers.has('pull_request_target')) {
    for (const step of stepBlocks) {
      const hasCheckout = step.some((entry) => /^\s*uses\s*:\s*['"]?actions\/checkout@/i.test(entry.text));
      if (!hasCheckout) continue;
      for (const entry of step) {
        if (
          /^\s*ref\s*:.*(?:github\.event\.pull_request\.head\.(?:sha|ref|label)|github\.head_ref|refs\/pull\/.+?\/(?:merge|head)\b)/i.test(entry.text) ||
          /^\s*repository\s*:.*github\.event\.pull_request\.head\.repo\.full_name/i.test(entry.text)
        ) {
          addFinding(
            'GHA001',
            'CRITICAL',
            entry.line,
            'Workflow triggers on pull_request_target and checks out untrusted PR head code, allowing arbitrary code execution with write GITHUB_TOKEN & repo secrets (Pwn Request).',
            'Use pull_request instead of pull_request_target, or never execute untrusted PR code inside a pull_request_target workflow.',
            entry.text
          );
          break;
        }
      }
    }
  }

  // --- GHA002 & GHA006 & GHA009: Inspect run: blocks ---
  for (const block of runBlocks) {
    for (const entry of block.lines) {
      const text = entry.text;
      if (!text.trim() || text.trim().startsWith('#')) continue;

      // GHA002: Script injection via untrusted GitHub expression directly in run:
      UNTRUSTED_EXPR_RE.lastIndex = 0;
      const injMatch = UNTRUSTED_EXPR_RE.exec(text);
      if (injMatch) {
        addFinding(
          'GHA002',
          'CRITICAL',
          entry.line,
          `Untrusted GitHub context "${injMatch[0]}" is interpolated directly inside a shell run: block, enabling command injection.`,
          'Bind the expression to a step env: variable (e.g. PR_TITLE: ${{ github.event.pull_request.title }}) and reference "$PR_TITLE" safely in shell.',
          text
        );
      }

      // GHA009: Untrusted input written to GITHUB_ENV or GITHUB_PATH
      if (/(>>?\s*"?\$?\{?GITHUB_(ENV|PATH)\}?|Out-File.*GITHUB_(ENV|PATH))/i.test(text) &&
          /\$\{\{\s*(github\.event\.|github\.head_ref)/i.test(text)) {
        addFinding(
          'GHA009',
          'HIGH',
          entry.line,
          'Untrusted GitHub event data is written directly into GITHUB_ENV or GITHUB_PATH, allowing environment/PATH hijacking (e.g. NODE_OPTIONS/LD_PRELOAD).',
          'Validate and sanitize inputs against a strict allowlist before writing to GITHUB_ENV or GITHUB_PATH.',
          text
        );
      }

      // GHA006: Remote piped shell execution
      for (const pat of PIPED_EXEC_PATTERNS) {
        if (pat.re.test(text)) {
          addFinding(
            'GHA006',
            'CRITICAL',
            entry.line,
            `Unverified remote payload execution detected (${pat.label}).`,
            'Download the script first, verify its SHA-256 checksum against a pinned value, and execute from disk.',
            text
          );
          break;
        }
      }

      // GHA006: Direct secret exfiltration via curl/wget or echo
      if (/\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/.test(text) &&
          /\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr|echo|printf)\b/i.test(text)) {
        addFinding(
          'GHA006',
          'HIGH',
          entry.line,
          'GitHub secret is interpolated directly into a network or stdout command inside run:, risking secret exposure in process args, logs, or external endpoints.',
          'Pass secrets via step env: variables and avoid passing them on command lines or echoing them.',
          text
        );
      }
    }
  }

  // --- GHA003: Unpinned Actions & GHA010: Docker image pinning ---
  for (let i = 0; i < lines.length; i++) {
    const clean = stripYamlComment(lines[i]);
    if (!clean.trim()) continue;

    // Action uses:
    const usesMatch = clean.match(/^\s*(?:-\s+)?uses\s*:\s*['"]?([^\s'"]+)['"]?/);
    if (usesMatch) {
      const ref = usesMatch[1];
      if (ref.startsWith('./') || ref.startsWith('../')) {
        // Local action inside repo: safe
      } else if (ref.startsWith('docker://')) {
        if (!/@sha256:[0-9a-f]{64}$/i.test(ref)) {
          addFinding(
            'GHA010',
            'MEDIUM',
            i + 1,
            `Docker action "${ref}" is not pinned to an immutable @sha256 digest.`,
            'Pin Docker actions to a full image digest (e.g. docker://image@sha256:...).',
            clean
          );
        }
      } else if (ref.includes('@')) {
        const [actionPath, versionRef] = ref.split('@');
        const isFullSha = /^[0-9a-fA-F]{40}$/.test(versionRef || '');
        if (!isFullSha) {
          const isOfficial = /^(actions|github)\//i.test(actionPath);
          const severity = isOfficial && !strictOfficialPinning ? 'MEDIUM' : 'HIGH';
          addFinding(
            'GHA003',
            severity,
            i + 1,
            `${isOfficial ? 'Official' : 'Third-party'} action "${ref}" is pinned to mutable ref "${versionRef}" instead of a 40-char commit SHA.`,
            `Pin "${actionPath}" to its full 40-character commit SHA (e.g. ${actionPath}@<40-char-sha> # ${versionRef}).`,
            clean
          );
        }
      } else {
        addFinding(
          'GHA003',
          'HIGH',
          i + 1,
          `Action "${ref}" has no version or commit SHA pinned.`,
          'Pin the action to a full 40-character commit SHA.',
          clean
        );
      }
    }

    // Container / service image pinning (GHA010)
    const imgMatch = clean.match(/^\s*(?:container|image)\s*:\s*['"]?([a-zA-Z0-9._/-]+(?::[a-zA-Z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?)['"]?\s*$/);
    if (imgMatch) {
      const img = imgMatch[1];
      if ((/:latest$/i.test(img) || !img.includes(':')) && !/@sha256:[0-9a-f]{64}$/i.test(img)) {
        addFinding(
          'GHA010',
          'MEDIUM',
          i + 1,
          `Container image "${img}" uses mutable ":latest" or omits an explicit version/digest.`,
          'Pin container images to an immutable @sha256 digest or exact immutable release tag.',
          clean
        );
      }
    }

    // Hardcoded secrets (GHA005) — strip ${{ ... }} expressions rather than skipping whole line
    const lineWithoutExprs = clean.replace(/\$\{\{[^}]*\}\}/g, '');
    for (const pat of SECRET_PATTERNS) {
      const m = pat.re.exec(lineWithoutExprs);
      if (m && !/YOUR_|REPLACE_ME|REDACTED|EXAMPLE_(?:KEY|TOKEN|SECRET|PASS)/i.test(m[0])) {
        addFinding(
          'GHA005',
          'CRITICAL',
          i + 1,
          `Hardcoded ${pat.label} detected in workflow YAML.`,
          'Move credentials into GitHub Actions Encrypted Secrets and reference them via ${{ secrets.NAME }}.',
          clean.replace(pat.re, '[REDACTED]')
        );
        break;
      }
    }

    // Self-hosted runner on untrusted triggers (GHA007)
    if (/^\s*runs-on\s*:.*self-hosted/i.test(clean)) {
      const riskyTriggers = ['pull_request', 'pull_request_target', 'issue_comment', 'discussion'].filter((t) =>
        triggers.has(t)
      );
      if (riskyTriggers.length > 0) {
        addFinding(
          'GHA007',
          'HIGH',
          i + 1,
          `Self-hosted runner is used with externally triggerable event(s): ${riskyTriggers.join(', ')}.`,
          'Use ephemeral GitHub-hosted runners for PR/comment workflows, or isolate ephemeral single-use self-hosted runners.',
          clean
        );
      }
    }

    // workflow_run unsafe artifact / checkout (GHA008)
    if (triggers.has('workflow_run')) {
      if (/uses\s*:\s*['"]?actions\/download-artifact@/i.test(clean) ||
          /github\.event\.workflow_run\.head_sha/i.test(clean)) {
        addFinding(
          'GHA008',
          'HIGH',
          i + 1,
          'Privileged workflow_run trigger downloads untrusted workflow artifacts or checks out workflow_run.head_sha.',
          'Treat downloaded artifacts as untrusted data (never execute them directly) and verify PR identity before touching secrets.',
          clean
        );
      }
    }
  }

  // --- GHA004: Permissions audit ---
  let hasTopLevelPermissions = false;
  let topLevelWriteCount = 0;
  let inTopPermBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const clean = stripYamlComment(lines[i]);
    if (!clean.trim()) continue;
    const indent = getIndent(clean);
    const trimmed = clean.trim();

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      if (indent === 0) hasTopLevelPermissions = true;
      addFinding(
        'GHA004',
        'CRITICAL',
        i + 1,
        'Explicit "permissions: write-all" grants full read/write GITHUB_TOKEN privileges across all scopes.',
        'Declare minimal read-only top-level permissions ("permissions: { contents: read }") and grant specific write scopes only to individual jobs that need them.',
        clean
      );
      continue;
    }

    if (indent === 0 && /^permissions\s*:/.test(trimmed)) {
      hasTopLevelPermissions = true;
      const rest = trimmed.replace(/^permissions\s*:\s*/, '').trim();
      if (rest.startsWith('{')) {
        inTopPermBlock = false;
        const inlineWrites = rest.match(
          /\b(?:contents|packages|id-token|actions|security-events|deployments|pull-requests|issues|checks|statuses|pages|attestations)\s*:\s*write\b/gi
        );
        if (inlineWrites) topLevelWriteCount += inlineWrites.length;
      } else {
        inTopPermBlock = rest === '';
      }
      continue;
    }
    if (indent === 0) {
      inTopPermBlock = false;
    }
    if (inTopPermBlock && indent > 0) {
      if (/^(contents|packages|id-token|actions|security-events|deployments|pull-requests|issues|checks|statuses|pages|attestations)\s*:\s*write\b/i.test(trimmed)) {
        topLevelWriteCount++;
      }
    }
  }

  if (topLevelWriteCount >= 2) {
    addFinding(
      'GHA004',
      'HIGH',
      1,
      `Top-level permissions block grants ${topLevelWriteCount} write scopes globally to every job in the workflow.`,
      'Restrict top-level permissions to read-only (contents: read) and scope write permissions per job.',
      'permissions: (multiple top-level write scopes)'
    );
  } else if (!hasTopLevelPermissions) {
    addFinding(
      'GHA004',
      'MEDIUM',
      1,
      'Workflow omits an explicit top-level "permissions:" block, falling back to repository/organization default GITHUB_TOKEN privileges.',
      'Add explicit least-privilege top-level "permissions: { contents: read }" (or "permissions: {}") to enforce defense in depth.',
      ''
    );
  }

  // --- GHA010: Missing timeout-minutes guardrail ---
  const hasTimeout = lines.some((l) => /^\s*timeout-minutes\s*:\s*\d+/.test(stripYamlComment(l)));
  if (!hasTimeout) {
    addFinding(
      'GHA010',
      'LOW',
      1,
      'No job declares "timeout-minutes:", inheriting GitHub Actions 360-minute (6h) default which risks runaway runner cost.',
      'Set explicit "timeout-minutes: 15" (or appropriate upper bound) on every job.',
      ''
    );
  }

  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) || (a.line - b.line));
  const summary = summarizeFindings(findings);
  const { score, grade } = computeSecurityScore(summary);
  const passed = summary.critical === 0 && summary.high === 0;

  return {
    schemaVersion: 1,
    tool: 'ghaguard',
    version: AUDITOR_VERSION,
    file: fileName,
    triggers: [...triggers],
    passed,
    securityScore: score,
    grade,
    summary,
    findings,
  };
}

/**
 * Audits a multi-file workflow bundle into one unified report.
 */
export function auditWorkflowBundle({ workflows = [], targetName = 'github-workflows-bundle', strictOfficialPinning = false } = {}) {
  const fileReports = [];
  const allFindings = [];

  for (const wf of workflows) {
    const filePath = String(wf.path || '.github/workflows/unnamed.yml');
    const report = auditWorkflowText(wf.content, filePath, { strictOfficialPinning });
    fileReports.push({
      file: filePath,
      passed: report.passed,
      securityScore: report.securityScore,
      grade: report.grade,
      summary: report.summary,
      triggers: report.triggers,
    });
    allFindings.push(...report.findings);
  }

  allFindings.sort(
    (a, b) =>
      (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) ||
      a.file.localeCompare(b.file) ||
      (a.line - b.line)
  );
  const summary = summarizeFindings(allFindings);
  const { score, grade } = computeSecurityScore(summary);
  const passed = summary.critical === 0 && summary.high === 0;

  return {
    schemaVersion: 1,
    tool: 'ghaguard',
    version: AUDITOR_VERSION,
    target: targetName,
    workflowCount: workflows.length,
    passed,
    securityScore: score,
    grade,
    summary,
    files: fileReports,
    findings: allFindings,
  };
}

/**
 * Converts single-workflow or bundle report into GitHub Code Scanning SARIF 2.1.0.
 */
export function workflowReportToSarif(report) {
  const rules = Object.values(RULES_CATALOG).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    helpUri: r.helpUri,
    defaultConfiguration: { level: SARIF_LEVEL[r.defaultSeverity] || 'warning' },
  }));

  const results = (report.findings || []).map((f) => ({
    ruleId: f.ruleId,
    level: SARIF_LEVEL[f.severity] || 'warning',
    message: { text: `${f.message} Remediation: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file || report.file || '.github/workflows/ci.yml' },
          region: { startLine: Math.max(1, Number(f.line) || 1) },
        },
      },
    ],
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'GHAGuard',
            version: AUDITOR_VERSION,
            informationUri: 'https://apify.com/store',
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converts single-workflow or bundle report into a GitHub PR / Step Summary Markdown scorecard.
 */
export function workflowReportToMarkdown(report) {
  const target = report.target || report.file || 'GitHub Workflows';
  const statusBadge = report.passed ? 'PASS' : 'FAIL';
  const lines = [
    `## GHAGuard Security & Supply-Chain Report — ${statusBadge}`,
    '',
    `- **Target**: \`${target}\``,
    `- **Security Score**: **${report.securityScore}/100** (Grade **${report.grade}**)`,
    `- **Findings**: ${report.summary.total} total (${report.summary.critical} CRITICAL, ${report.summary.high} HIGH, ${report.summary.medium} MEDIUM, ${report.summary.low} LOW)`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No supply-chain, injection, or permission issues detected.');
  } else {
    lines.push('| Severity | Rule | Location | Issue |');
    lines.push('|---|---|---|---|');
    for (const f of report.findings.slice(0, 50)) {
      const safeMsg = f.message.replace(/\|/g, '\\|');
      lines.push(`| **${f.severity}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${safeMsg} |`);
    }
    if (report.findings.length > 50) {
      lines.push(`| ... | ... | ... | _${report.findings.length - 50} additional findings omitted_ |`);
    }
  }
  return `${lines.join('\n')}\n`;
}
