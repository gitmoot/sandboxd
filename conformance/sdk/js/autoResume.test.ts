// sandboxd-authored: a sandbox created with autoResume wakes when a command
// reaches its paused envd (docs/compatibility.md#pause-and-resume). Copied by
// conformance/run.py into the js-e2b suite as tests/sandboxd/.
import { expect, test } from 'vitest'

import { Sandbox } from '../../src'

test('auto-resume wakes a paused sandbox on a command', async () => {
  const sandbox = await Sandbox.create({ timeoutMs: 120_000, lifecycle: { onTimeout: 'pause', autoResume: true } })
  try {
    expect(await sandbox.pause()).toBe(true)
    expect((await Sandbox.getInfo(sandbox.sandboxId)).state).toBe('paused')
    const result = await sandbox.commands.run('echo woke')
    expect(result.stdout.trim()).toBe('woke')
    expect((await Sandbox.getInfo(sandbox.sandboxId)).state).toBe('running')
  } finally {
    await sandbox.kill()
  }
}, 60_000)
