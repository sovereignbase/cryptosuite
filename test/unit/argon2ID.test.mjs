import assert from 'node:assert/strict'
import { argon2Sync } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { afterEach, test, vi } from 'vitest'
import * as source from '../../src/argon2ID/index.ts'
import { wasmBase64 } from '../../src/argon2ID/wasm/embedded.ts'
import * as esm from '@sovereignbase/cryptosuite/argon2ID'
import { expectCodeSync } from '../support/index.mjs'

const require = createRequire(import.meta.url)
const cjs = require('@sovereignbase/cryptosuite/argon2ID')
const implementations = [
  ['source', source],
  ['ESM', esm],
  ['CJS', cjs],
]
const input = new TextEncoder().encode('password')
const salt = new TextEncoder().encode('somesalt')
const Instance = WebAssembly.Instance

function observeInstances(transform = (exports) => exports) {
  const instances = []
  vi.spyOn(WebAssembly, 'Instance').mockImplementation(function (module) {
    const instance = new Instance(module)
    instances.push(instance)
    return { exports: transform(instance.exports) }
  })
  return instances
}

function reference(message, nonce, memoryMiB, passes, tagLength) {
  return new Uint8Array(
    argon2Sync('argon2id', {
      message,
      nonce,
      memory: memoryMiB * 1024,
      passes,
      parallelism: 1,
      tagLength,
    })
  )
}

afterEach(() => {
  vi.restoreAllMocks()
  for (const [, api] of implementations) api.destroyArgon2IDWasm()
})

test('embedded SIMD -Os binary matches the binary asset and RFC 9106 vector', () => {
  const binary = readFileSync(
    new URL('../../src/argon2ID/wasm/build/simd-Os.wasm', import.meta.url)
  )
  assert.equal(binary.length, 10111)
  assert.deepEqual(Buffer.from(wasmBase64, 'base64'), binary)
  const module = new WebAssembly.Module(binary)
  assert.deepEqual(WebAssembly.Module.imports(module), [])
  assert.deepEqual(
    WebAssembly.Module.exports(module)
      .map(({ name }) => name)
      .sort(),
    ['__heap_base', 'hash', 'memory']
  )
  const { memory, __heap_base, hash } = new Instance(module).exports
  const base = Math.ceil(Number(__heap_base.value) / 64) * 64
  const bytes = new Uint8Array(memory.buffer)
  bytes.fill(1, base, base + 32)
  bytes.fill(2, base + 32, base + 48)
  bytes.fill(3, base + 48, base + 56)
  bytes.fill(4, base + 64, base + 76)
  assert.equal(
    hash(
      base,
      32,
      base + 32,
      16,
      base + 48,
      8,
      base + 64,
      12,
      base + 128,
      32,
      32,
      3,
      4,
      base + 192,
      32 * 1024
    ),
    0
  )
  assert.equal(
    Buffer.from(bytes.subarray(base + 128, base + 160)).toString('hex'),
    '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659'
  )
  assert.ok(bytes.subarray(base, base + 32).every((byte) => byte === 0))
  assert.ok(bytes.subarray(base + 48, base + 56).every((byte) => byte === 0))
  assert.ok(
    bytes
      .subarray(base + 192, base + 192 + 32 * 1024)
      .every((byte) => byte === 0)
  )
  // An empty workspace rejects allocation without allocating GiB of memory.
  const checkMemoryLimit = (memoryMiB) =>
    hash(
      base,
      32,
      base + 32,
      16,
      0,
      0,
      0,
      0,
      base + 128,
      32,
      memoryMiB * 1024,
      1,
      1,
      base + 192,
      0
    )
  void assert.equal(checkMemoryLimit(2048), -22) // Allocation failure: cost accepted.
  void assert.equal(checkMemoryLimit(2049), -15) // Memory cost exceeds the C limit.
})

for (const [name, api] of implementations) {
  test(`${name}: 48 Argon2id cases match Node/OpenSSL`, () => {
    for (let i = 0; i < 48; i++) {
      // Include empty passwords, unaligned subarrays, and long BLAKE2 outputs.
      const password = Uint8Array.from(
        { length: 1 + i * 7 },
        (_, j) => j + i
      ).subarray(1)
      const nonce = Uint8Array.from({ length: 8 + i }, (_, j) => j * 3 + i)
      const memory = 1 + (i % 3)
      const passes = 1 + (i % 3)
      const length = [4, 16, 32, 64, 65, 112][i % 6]
      const beforePassword = password.slice()
      const beforeNonce = nonce.slice()
      const result = api.argon2ID(password, nonce, memory, passes, length)
      assert.deepEqual(
        result,
        reference(password, nonce, memory, passes, length)
      )
      assert.equal(Object.getPrototypeOf(result), Uint8Array.prototype)
      assert.deepEqual(password, beforePassword)
      assert.deepEqual(nonce, beforeNonce)
    }
  })

  test(`${name}: validates byte types and numeric bounds with CryptosuiteError`, () => {
    for (const value of [
      null,
      undefined,
      'password',
      new ArrayBuffer(8),
      new Uint16Array(8),
    ]) {
      expectCodeSync(
        () => api.argon2ID(value, salt, 1, 1, 32),
        'BUFFER_SOURCE_EXPECTED'
      )
      expectCodeSync(
        () => api.argon2ID(input, value, 1, 1, 32),
        'BUFFER_SOURCE_EXPECTED'
      )
    }
    expectCodeSync(
      () => api.argon2ID(input, new Uint8Array(7), 1, 1, 32),
      'ARGON2ID_PARAMETERS_INVALID'
    )
    for (const value of [NaN, Infinity, -1, 0, 0.5, '1', 2049, 4095, 4096]) {
      expectCodeSync(
        () => api.argon2ID(input, salt, value, 1, 32),
        'ARGON2ID_PARAMETERS_INVALID'
      )
    }
    for (const value of [NaN, Infinity, -1, 0, 1.5, 0x100000000]) {
      expectCodeSync(
        () => api.argon2ID(input, salt, 1, value, 32),
        'ARGON2ID_PARAMETERS_INVALID'
      )
    }
    for (const value of [NaN, Infinity, -1, 0, 3, 4.5, 0x100000000]) {
      expectCodeSync(
        () => api.argon2ID(input, salt, 1, 1, value),
        'ARGON2ID_PARAMETERS_INVALID'
      )
    }
    expectCodeSync(
      () => api.argon2ID(input, salt, 1, 1, 0xffffffff),
      'ARGON2ID_PARAMETERS_INVALID'
    )
  })

  test(`${name}: reuses, wipes, and explicitly releases WASM memory`, () => {
    api.destroyArgon2IDWasm()
    let workspaceOffset
    const instances = observeInstances((exports) => ({
      ...exports,
      hash(...args) {
        workspaceOffset = args[13]
        return exports.hash(...args)
      },
    }))
    const fill = vi.spyOn(Uint8Array.prototype, 'fill')
    const result = api.argon2ID(input, salt, 1, 1, 32)
    const { memory, __heap_base } = instances[0].exports
    // JS must not make a second pass over the workspace already wiped by C.
    const wasmWipes = fill.mock.calls.filter(
      (_, index) => fill.mock.contexts[index].buffer === memory.buffer
    )
    void assert.equal(wasmWipes.length, 1)
    void assert.equal(wasmWipes[0][2], workspaceOffset)
    void fill.mockRestore()
    assert.ok(
      new Uint8Array(memory.buffer, Number(__heap_base.value)).every(
        (byte) => byte === 0
      )
    )
    assert.notEqual(result.buffer, memory.buffer)
    api.argon2ID(input, salt, 2, 1, 32)
    api.argon2ID(input, salt, 1, 1, 32)
    assert.equal(instances.length, 1)
    assert.deepEqual(result, reference(input, salt, 1, 1, 32))
    api.destroyArgon2IDWasm()
    assert.ok(new Uint8Array(memory.buffer).every((byte) => byte === 0))
    api.destroyArgon2IDWasm()
    assert.deepEqual(api.argon2ID(input, salt, 1, 1, 32), result)
    assert.equal(instances.length, 2)
  })

  test(`${name}: reports unavailable WebAssembly and recovers`, () => {
    vi.stubGlobal('WebAssembly', undefined)
    try {
      expectCodeSync(
        () => api.argon2ID(input, salt, 1, 1, 32),
        'ALGORITHM_UNSUPPORTED'
      )
    } finally {
      vi.unstubAllGlobals()
    }
    assert.deepEqual(
      api.argon2ID(input, salt, 1, 1, 32),
      reference(input, salt, 1, 1, 32)
    )
  })

  test(`${name}: converts module compilation and allocation failures`, () => {
    vi.spyOn(WebAssembly, 'Module').mockImplementation(function () {
      throw new WebAssembly.CompileError('SIMD unavailable')
    })
    expectCodeSync(
      () => api.argon2ID(input, salt, 1, 1, 32),
      'ALGORITHM_UNSUPPORTED'
    )
    vi.restoreAllMocks()
    const grow = vi
      .spyOn(WebAssembly.Memory.prototype, 'grow')
      .mockImplementation(() => {
        throw new RangeError('allocation failed')
      })
    expectCodeSync(() => api.argon2ID(input, salt, 1, 1, 32), 'ARGON2ID_FAILED')
    // The inclusive maximum must reach allocation, not parameter rejection.
    void expectCodeSync(
      () => api.argon2ID(input, salt, 2048, 1, 32),
      'ARGON2ID_FAILED'
    )
    grow.mockRestore()
    assert.deepEqual(
      api.argon2ID(input, salt, 1, 1, 32),
      reference(input, salt, 1, 1, 32)
    )
  })

  for (const failure of ['status', 'trap']) {
    test(`${name}: wipes all linear memory on ${failure} and recreates the instance`, () => {
      const instances = observeInstances((exports) => ({
        ...exports,
        hash(...args) {
          const bytes = new Uint8Array(exports.memory.buffer)
          void bytes.fill(0xa5) // Include the C stack, static data, and workspace.
          if (failure === 'trap') throw new WebAssembly.RuntimeError('trap')
          return -22
        },
      }))
      const fill = vi.spyOn(Uint8Array.prototype, 'fill')
      const error = expectCodeSync(
        () => api.argon2ID(input, salt, 1, 1, 32),
        'ARGON2ID_FAILED'
      )
      if (failure === 'status') assert.match(error.message, /-22/)
      const { memory } = instances[0].exports
      assert.ok(new Uint8Array(memory.buffer).every((byte) => byte === 0))
      const wipes = fill.mock.calls.filter(
        ([value], index) =>
          value === 0 && fill.mock.contexts[index].buffer === memory.buffer
      )
      void assert.deepEqual(wipes, [[0]])
      vi.restoreAllMocks()
      assert.deepEqual(
        api.argon2ID(input, salt, 1, 1, 32),
        reference(input, salt, 1, 1, 32)
      )
    })
  }
}

test('Argon2id is exported only through its own package subpath', async () => {
  for (const entry of [
    await import('@sovereignbase/cryptosuite'),
    require('@sovereignbase/cryptosuite'),
  ]) {
    assert.equal('argon2ID' in entry, false)
    assert.equal('destroyArgon2IDWasm' in entry, false)
    assert.equal('argon2ID' in entry.Cryptographic, false)
  }
  for (const [, api] of implementations) {
    assert.deepEqual(Object.keys(api).sort(), [
      'argon2ID',
      'destroyArgon2IDWasm',
    ])
  }
})
