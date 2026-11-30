import { runProcessSync } from '@orca/process-host'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { devNull, tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import {
  extractForkAuditInputs,
  inspectForkCandidate,
  requireForkCandidateReview
} from './fork-upstream-candidate.mjs'

it('binds approval to the reviewed Git tree and extracts audit data without executing hooks', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'orca-fork-candidate-'))
  const repo = join(scratch, 'source')
  const git = (...args) => {
    const result = runProcessSync({
      program: 'git',
      args: [
        '-c',
        'user.name=Fixture',
        '-c',
        'user.email=fixture@example.com',
        '-c',
        'commit.gpgsign=false',
        '-c',
        `core.hooksPath=${devNull}`,
        ...args
      ],
      cwd: repo,
      timeoutMs: 5_000
    })
    expect(result.code, result.stderr).toBe(0)
    return result.stdout.trim()
  }
  const commit = (label) => {
    git('add', '-A')
    git('commit', '-m', label)
    return git('rev-parse', 'HEAD')
  }
  try {
    mkdirSync(repo)
    git('init')
    for (const workspace of ['.', 'mobile', 'cloud', 'docs/site', 'config/audit-tools']) {
      const directory = join(repo, workspace)
      mkdirSync(directory, { recursive: true })
      writeFileSync(join(directory, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\n")
      writeFileSync(join(directory, 'pnpm-workspace.yaml'), 'packages: []\n')
    }
    const base = commit('trusted')
    const hook = join(repo, 'config', 'pnpmfile.cjs')
    writeFileSync(hook, 'throw new Error("candidate hook executed")\n')
    writeFileSync(join(repo, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters: {}\n")
    const candidate = commit('changed hooks and lockfile')
    const report = inspectForkCandidate(repo, base, candidate)
    expect(report.sensitivePaths).toEqual(['config/pnpmfile.cjs', 'pnpm-lock.yaml'])
    expect(() => requireForkCandidateReview(report, base)).toThrow(/authorize this exact candidate/)
    requireForkCandidateReview(report, candidate)

    writeFileSync(join(repo, 'pnpm-lock.yaml'), 'dirty worktree\n')
    const audit = join(scratch, 'audit')
    extractForkAuditInputs(repo, candidate, audit)
    expect(readFileSync(join(audit, 'pnpm-lock.yaml'), 'utf8')).toBe(
      "lockfileVersion: '9.0'\nimporters: {}\n"
    )
    expect(() => readFileSync(join(audit, 'config', 'pnpmfile.cjs'))).toThrow(/ENOENT/)

    git(
      'update-index',
      '--cacheinfo',
      `120000,${git('hash-object', 'config/pnpmfile.cjs')},pnpm-lock.yaml`
    )
    git('commit', '-m', 'replace required lockfile with a symlink')
    const symlink = git('rev-parse', 'HEAD')
    expect(() => extractForkAuditInputs(repo, symlink, join(scratch, 'symlink'))).toThrow(
      /must be regular files/
    )
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})
