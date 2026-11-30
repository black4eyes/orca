import { runProcessSync } from '@orca/process-host'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { devNull } from 'node:os'
import { parseArgs } from 'node:util'
import { pathToFileURL } from 'node:url'

const upstream = 'https://github.com/stablyai/orca.git'
const provenanceFile = 'config/fork-upstream.sha'
const workspaces = ['.', 'mobile', 'cloud', 'docs/site', 'config/audit-tools']
const inputPath =
  /(?:^|\/)(?:package\.json|pnpm-(?:lock|workspace)\.yaml|Cargo\.(?:lock|toml)|\.npmrc|\.gitmodules|\.gitattributes|\.pnpmfile\.[cm]?js|AGENTS\.md|SKILL\.md)$/
const buildPath =
  /^(?:\.(?:github|agents|claude)\/|config\/|native\/|src\/packages\/|resources\/build\/|skill-guides\/|electron\.vite\.config\.)/
const auditPath =
  /^(?:(?:config\/patches|mobile\/patches)\/.+\.patch|native\/[^/]+\/Cargo\.(?:toml|lock))$/
const auditFiles = new Set(
  workspaces.flatMap((workspace) =>
    ['pnpm-lock.yaml', 'pnpm-workspace.yaml'].map((file) =>
      workspace === '.' ? file : `${workspace}/${file}`
    )
  )
)

function gitResult(cwd, args, captureStdoutAsBytes = false) {
  const result = runProcessSync({
    program: 'git',
    args: [
      '--no-replace-objects',
      '-c',
      `core.hooksPath=${devNull}`,
      '-c',
      'protocol.ext.allow=never',
      ...args
    ],
    cwd,
    captureStdoutAsBytes,
    maxOutputBytes: 32 * 1024 * 1024,
    timeoutMs: 120_000
  })
  if (result.code !== 0 || result.timedOut || result.outputTruncated) {
    throw new Error(`Git ${args[0]} failed: ${result.stderr.trim()}`)
  }
  return result
}

function git(cwd, args) {
  return gitResult(cwd, args).stdout
}

export function fullCommit(repo, commit) {
  if (!/^[a-f0-9]{40}$/.test(commit ?? '')) {
    throw new Error('A full lowercase Git commit SHA is required')
  }
  if (git(repo, ['cat-file', '-t', commit]).trim() !== 'commit') {
    throw new Error('Expected a Git commit')
  }
  return commit
}

export function inspectForkCandidate(repo, base, candidate) {
  fullCommit(repo, base)
  fullCommit(repo, candidate)
  git(repo, ['merge-base', '--is-ancestor', base, candidate])
  const paths = git(repo, [
    'diff',
    '--no-ext-diff',
    '--no-textconv',
    '--no-renames',
    '--name-only',
    '-z',
    base,
    candidate,
    '--'
  ])
    .split('\0')
    .filter(Boolean)
  const sensitivePaths = paths.filter((path) => inputPath.test(path) || buildPath.test(path))
  return { base, candidate, sensitivePaths }
}

export function requireForkCandidateReview(report, reviewed) {
  if (report.sensitivePaths.length > 0 && reviewed !== report.candidate) {
    throw new Error(
      'Build or dependency inputs changed. Review and authorize this exact candidate SHA.'
    )
  }
}

export function extractForkAuditInputs(repo, candidate, destination) {
  fullCommit(repo, candidate)
  mkdirSync(destination, { recursive: false })
  const entries = git(repo, [
    'ls-tree',
    '-r',
    '-z',
    candidate,
    '--',
    ...auditFiles,
    'native',
    'config/patches',
    'mobile/patches'
  ])
    .split('\0')
    .filter(Boolean)
  const copied = new Set()
  for (const entry of entries) {
    const tab = entry.indexOf('\t')
    const path = entry.slice(tab + 1)
    if (!auditFiles.has(path) && !auditPath.test(path)) {
      continue
    }
    const [, blob] = /^100(?:644|755) blob ([a-f0-9]{40})$/.exec(entry.slice(0, tab)) ?? []
    if (
      !blob ||
      path
        .split('/')
        .some((part) => !/^[a-zA-Z0-9_@.+-]+$/.test(part) || part === '.' || part === '..')
    ) {
      throw new Error('Audit inputs must be regular files with portable paths')
    }
    const target = join(destination, path)
    mkdirSync(dirname(target), { recursive: true })
    const bytes = gitResult(repo, ['cat-file', 'blob', blob], true).stdoutBytes
    if (!bytes) {
      throw new Error('Could not read candidate audit input')
    }
    writeFileSync(target, bytes, { flag: 'wx' })
    copied.add(path)
  }
  for (const expected of auditFiles) {
    if (!copied.has(expected)) {
      throw new Error(`Missing candidate audit input ${expected}`)
    }
  }
}

export function inspectOfficialUpstream(repo, anchor, candidate) {
  git(repo, [
    'fetch',
    '--no-tags',
    '--no-recurse-submodules',
    '--no-write-fetch-head',
    upstream,
    '+refs/heads/main:refs/orca-upstream/candidate'
  ])
  const tip = git(repo, ['rev-parse', 'refs/orca-upstream/candidate']).trim()
  const target = candidate ?? tip
  fullCommit(repo, target)
  git(repo, ['merge-base', '--is-ancestor', target, tip])
  return inspectForkCandidate(repo, anchor, target)
}

function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      repo: { type: 'string' },
      base: { type: 'string' },
      candidate: { type: 'string' },
      reviewed: { type: 'string' },
      'audit-dir': { type: 'string' }
    }
  })
  const repo = resolve(values.repo ?? '.')
  switch (positionals[0]) {
    case 'official': {
      const base = values.base ?? readFileSync(join(repo, provenanceFile), 'utf8').trim()
      console.log(JSON.stringify(inspectOfficialUpstream(repo, base, values.candidate), null, 2))
      return
    }
    case 'gate': {
      const report = inspectForkCandidate(repo, values.base, values.candidate)
      console.log(JSON.stringify(report, null, 2))
      requireForkCandidateReview(report, values.reviewed)
      if (report.sensitivePaths.includes(provenanceFile)) {
        const anchor = git(repo, ['show', `${report.base}:${provenanceFile}`]).trim()
        const next = git(repo, ['show', `${report.candidate}:${provenanceFile}`]).trim()
        inspectOfficialUpstream(repo, anchor, next)
        git(repo, ['merge-base', '--is-ancestor', next, report.candidate])
      }
      if (values['audit-dir']) {
        extractForkAuditInputs(repo, report.candidate, resolve(values['audit-dir']))
      }
      return
    }
    default:
      throw new Error('Expected official or gate')
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
