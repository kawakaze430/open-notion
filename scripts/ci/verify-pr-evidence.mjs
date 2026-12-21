#!/usr/bin/env node
/**
 * Fail-closed PR Evidence & Diff Verification Gate for open-notion.
 *
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs --test-report <path.json> --diff <path.diff> --commit-msg <msg>
 *
 * Fails closed (exit code 1) on ANY violation:
 *   - Missing/unparseable JSON test report, 0 tests executed, >0 failed, or >0 skipped
 *   - Forbidden shortcuts in diff: spoofable x-tenant-id/x-actor-* header reads,
 *     hardcoded fallback secrets, toy hashes (FNV-1a / MD5), continue-on-error: true
 *   - Forbidden commit/PR message directives: Closes #2, Fixes #2, Closes #3, Fixes #3
 */

import fs from 'node:fs'

function parseArgs(argv) {
    const args = {}
    for (let i = 2; i < argv.length; i += 1) {
        const key = argv[i]
        if (key.startsWith('--') && i + 1 < argv.length) {
            args[key.slice(2)] = argv[i + 1]
            i += 1
        }
    }
    return args
}

const FORBIDDEN_DIFF_PATTERNS = [
    {
        name: 'spoofable-identity-header-trust',
        regex: /^\+.*(?:headers|META)(?:\.get\(|\[)\s*["'](?:HTTP_)?x[-_](tenant|actor|user|org)[-_](id|roles|permissions)["']/i,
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
]

const TRACKER = String.raw`(?:(?:kawakaze430/open-notion)?#|https://github\.com/kawakaze430/open-notion/issues/)[23]\b`
const FORBIDDEN_COMMIT_REGEX = new RegExp(
    String.raw`\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?)\s*:?\s*(?:(?:#\d+)\s*,\s*)*${TRACKER}`,
    'i'
)
const PART_OF = new RegExp(String.raw`\bpart of\s+${TRACKER}`, 'i')

function main() {
    const args = parseArgs(process.argv)
    const errors = []

    if (!args['test-report']) {
        errors.push('Missing required --test-report <path.json> argument.')
    } else {
        try {
            const raw = fs.readFileSync(args['test-report'], 'utf8')
            const report = JSON.parse(raw)
            const { total, passed, failed, skipped } = report
            if (
                ![total, passed, failed, skipped].every((n) => Number.isSafeInteger(n) && n >= 0) ||
                total === 0 ||
                passed + failed + skipped !== total
            ) {
                errors.push('Invalid or inconsistent report counts, including failed and skipped.')
            }
            if (failed > 0) {
                errors.push(`Test report contains ${failed} failed test(s).`)
            }
            if (skipped > 0) {
                errors.push(`Test report contains ${skipped} skipped test(s); 0 skipped required.`)
            }
            if (passed !== total) {
                errors.push(`Passed tests (${passed}) must equal total tests (${total}).`)
            }
        } catch (err) {
            errors.push(`Unable to parse --test-report JSON: ${err.message}`)
        }
    }

    let scoped = false
    if (!args.diff) {
        errors.push('Missing --diff')
    }
    if (args.diff) {
        try {
            const diffText = fs.readFileSync(args.diff, 'utf8')
            if (!/^(?:\+\+\+ b\/|--- a\/)\S+/m.test(diffText)) {
                errors.push('Missing or invalid diff')
            }
            let currentFile = ''
            for (const line of diffText.split('\n')) {
                if (line.startsWith('+++ b/')) {
                    currentFile = line.slice(6).trim()
                    if (/open_notion|open-notion|verify-pr-evidence/.test(currentFile)) {
                        scoped = true
                    }
                    continue
                }
                if (
                    /(?:^|\/)(?:tests\/|test_[^/]+\.py$)/.test(currentFile) ||
                    currentFile.includes('.test.') ||
                    currentFile === 'scripts/ci/verify-pr-evidence.mjs' ||
                    !/\.(?:[mc]?[jt]sx?|py|sh|ya?ml)$/.test(currentFile)
                ) {
                    continue
                }
                for (const rule of FORBIDDEN_DIFF_PATTERNS) {
                    if (rule.regex.test(line)) {
                        errors.push(`[${rule.name}] ${currentFile}: ${rule.message}`)
                    }
                }
            }
        } catch (err) {
            errors.push(`Unable to read --diff file: ${err.message}`)
        }
    }

    let message = args['commit-msg'] ?? ''
    if (args.commits) {
        message += '\n' + fs.readFileSync(args.commits, 'utf8')
    }
    let reference = message
    if (args.event) {
        const event = JSON.parse(fs.readFileSync(args.event, 'utf8'))
        if (event.pull_request) {
            reference = event.pull_request.title + '\n' + (event.pull_request.body ?? '')
            message += '\n' + reference
        }
    }
    if (!message.trim()) {
        errors.push('Missing PR or commit text.')
    }
    if (scoped && !PART_OF.test(reference)) {
        errors.push('Include Part of #2 or Part of #3 for Open Notion changes.')
    }
    if (FORBIDDEN_COMMIT_REGEX.test(message)) {
        errors.push('Commit/PR text must NEVER use Closes #2/#3 or Fixes #2/#3; use Part of #2/#3.')
    }

    if (errors.length > 0) {
        console.error('VERIFICATION GATE FAILED:')
        for (const e of errors) {
            console.error(`  - ${e}`)
        }
        process.exit(1)
    }

    console.info('VERIFICATION GATE PASSED (0 errors, 0 failed tests, 0 skipped tests).')
}

main()
