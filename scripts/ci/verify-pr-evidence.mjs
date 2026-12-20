#!/usr/bin/env node
/**
 * Fail-closed PR Evidence & Diff Verification Gate for open-notion.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs --test-report <path.json> [--diff <path.diff>] [--commit-msg <msg>]
 *
 * Fails closed (exit code 1) on ANY violation:
 *   - Missing/unparseable JSON test report, 0 tests executed, >0 failed, or >0 skipped
 *   - Forbidden shortcuts in diff: spoofable x-tenant-id/x-actor-* header reads,
 *     hardcoded fallback secrets, toy hashes (FNV-1a / MD5), continue-on-error: true
 *   - Forbidden commit/PR message directives: Closes #2, Fixes #2, Closes #3, Fixes #3
 */

import fs from 'node:fs';

function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i += 1) {
    const key = argv[i];
    if (key.startsWith('--') && i + 1 < argv.length) {
      args[key.slice(2)] = argv[i + 1];
      i += 1;
    }
  }
  return args;
}

const FORBIDDEN_DIFF_PATTERNS = [
  {
    name: 'spoofable-identity-header-trust',
    regex: /^\+.*headers\.get\(\s*["']x-(tenant|actor|user|org)-(id|roles|permissions)["']/i,
    message: 'Production code must NEVER trust spoofable client identity headers.',
  },
  {
    name: 'toy-hash-fnv-or-md5',
    regex: /^\+.*(hashlib\.md5\(|2166136261|16777619|fnv1a)/i,
    message: 'Toy hashes (FNV-1a, MD5) are strictly forbidden; use SHA-256 / HMAC-SHA256 / AES-256-GCM.',
  },
  {
    name: 'workflow-continue-on-error',
    regex: /^\+.*continue-on-error\s*:\s*true/i,
    message: 'continue-on-error: true is forbidden in verification workflows.',
  },
  {
    name: 'hardcoded-signing-secret-fallback',
    regex: /^\+.*OPEN_NOTION_SIGNING_SECRET["']\s*,\s*["'][^"']{4,}["']/,
    message: 'Hardcoded fallback value for OPEN_NOTION_SIGNING_SECRET is forbidden.',
  },
];

const FORBIDDEN_COMMIT_REGEX = /\b(closes|fixes|resolves)\s+#(2|3)\b/i;

function main() {
  const args = parseArgs(process.argv);
  const errors = [];

  if (!args['test-report']) {
    errors.push('Missing required --test-report <path.json> argument.');
  } else {
    try {
      const raw = fs.readFileSync(args['test-report'], 'utf8');
      const report = JSON.parse(raw);
      const total = Number(report.total ?? report.numTotalTests ?? 0);
      const passed = Number(report.passed ?? report.numPassedTests ?? 0);
      const failed = Number(report.failed ?? report.numFailedTests ?? 0);
      const skipped = Number(report.skipped ?? report.numPendingTests ?? 0);
      if (!Number.isFinite(total) || total <= 0) {
        errors.push(`Test report must contain >0 executed tests (got total=${total}).`);
      }
      if (failed > 0) {
        errors.push(`Test report contains ${failed} failed test(s).`);
      }
      if (skipped > 0) {
        errors.push(`Test report contains ${skipped} skipped test(s); 0 skipped required.`);
      }
      if (passed !== total) {
        errors.push(`Passed tests (${passed}) must equal total tests (${total}).`);
      }
    } catch (err) {
      errors.push(`Unable to parse --test-report JSON: ${err.message}`);
    }
  }

  if (args.diff) {
    try {
      const diffText = fs.readFileSync(args.diff, 'utf8');
      let currentFile = '';
      for (const line of diffText.split('\n')) {
        if (line.startsWith('+++ b/')) {
          currentFile = line.slice(6).trim();
          continue;
        }
        if (
          currentFile.includes('test_') ||
          currentFile.includes('.test.') ||
          currentFile.endsWith('verify-pr-evidence.mjs')
        ) {
          continue;
        }
        for (const rule of FORBIDDEN_DIFF_PATTERNS) {
          if (rule.regex.test(line)) {
            errors.push(`[${rule.name}] ${currentFile}: ${rule.message}`);
          }
        }
      }
    } catch (err) {
      errors.push(`Unable to read --diff file: ${err.message}`);
    }
  }

  if (args['commit-msg'] && FORBIDDEN_COMMIT_REGEX.test(args['commit-msg'])) {
    errors.push('Commit/PR text must NEVER use Closes #2/#3 or Fixes #2/#3; use Part of #2/#3.');
  }

  if (errors.length > 0) {
    console.error('VERIFICATION GATE FAILED:');
    for (const e of errors) {
      console.error(`  - ${e}`);
    }
    process.exit(1);
  }

  console.log('VERIFICATION GATE PASSED (0 errors, 0 failed tests, 0 skipped tests).');
}

main();
