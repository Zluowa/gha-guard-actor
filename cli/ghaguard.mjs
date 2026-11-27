#!/usr/bin/env node
/**
 * ghaguard.mjs — Zero-dependency CLI for GitHub Actions Workflow Security & Supply-Chain Auditing
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  auditWorkflowText,
  auditWorkflowBundle,
  workflowReportToSarif,
  workflowReportToMarkdown,
} from '../src/workflow-auditor.mjs';

function collectWorkflowFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return [{ path: targetPath, content: fs.readFileSync(resolved, 'utf8') }];
  }
  const wfDir = fs.existsSync(path.join(resolved, '.github', 'workflows'))
    ? path.join(resolved, '.github', 'workflows')
    : resolved;
  const entries = fs.readdirSync(wfDir, { withFileTypes: true });
  const results = [];
  for (const e of entries) {
    if (e.isFile() && /\.(ya?ml)$/i.test(e.name)) {
      const full = path.join(wfDir, e.name);
      results.push({
        path: path.relative(resolved, full).replace(/\\/g, '/'),
        content: fs.readFileSync(full, 'utf8'),
      });
    }
  }
  return results;
}

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      'ghaguard v1.0.0 — Zero-dependency GitHub Actions Security & Supply-Chain Auditor',
      '',
      'Usage:',
      '  ghaguard [target_dir_or_workflow.yml] [--sarif] [--markdown] [--strict-official]',
      '',
      'Options:',
      '  --sarif            Output SARIF 2.1.0 JSON for GitHub Code Scanning',
      '  --markdown         Output Markdown security scorecard for PR / Step Summary',
      '  --strict-official  Treat unpinned official actions/* & github/* as HIGH severity',
      '  -h, --help         Show this help message',
      '',
      'Exit codes:',
      '  0  PASS (no CRITICAL or HIGH findings)',
      '  1  FAIL (CRITICAL or HIGH findings detected)',
      '  2  Invalid input or runtime error',
      '',
    ].join('\n')
  );
  process.exit(0);
}

const target = args.find((a) => !a.startsWith('--')) || '.';
const wantSarif = args.includes('--sarif');
const wantMarkdown = args.includes('--markdown');
const strictOfficialPinning = args.includes('--strict-official');

try {
  const workflows = collectWorkflowFiles(target);
  if (workflows.length === 0) {
    process.stderr.write(`No GitHub Actions workflow YAML files found under "${target}".\n`);
    const emptyReport = auditWorkflowBundle({
      workflows: [],
      targetName: path.basename(path.resolve(target)),
      strictOfficialPinning,
    });
    if (wantSarif) {
      process.stdout.write(`${JSON.stringify(workflowReportToSarif(emptyReport), null, 2)}\n`);
    } else if (wantMarkdown) {
      process.stdout.write(workflowReportToMarkdown(emptyReport));
    } else {
      process.stdout.write(`${JSON.stringify(emptyReport, null, 2)}\n`);
    }
    process.exit(0);
  }
  const report =
    workflows.length === 1
      ? auditWorkflowText(workflows[0].content, workflows[0].path, { strictOfficialPinning })
      : auditWorkflowBundle({ workflows, targetName: path.basename(path.resolve(target)), strictOfficialPinning });

  if (wantSarif) {
    process.stdout.write(`${JSON.stringify(workflowReportToSarif(report), null, 2)}\n`);
  } else if (wantMarkdown) {
    process.stdout.write(workflowReportToMarkdown(report));
  } else {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  }
  process.exit(report.passed ? 0 : 1);
} catch (err) {
  process.stderr.write(`GHAGuard error: ${err.message}\n`);
  process.exit(2);
}
