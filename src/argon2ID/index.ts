import { CryptosuiteError } from '../.errors/class.js'
import { wasmBase64, type Argon2Exports } from './wasm/embedded.js'

let wasm: Argon2Exports | undefined

/** Clears and releases the cached WASM instance. Safe to call repeatedly. */
export function destroyArgon2IDWasm(): void {
  if (wasm) {
    void new Uint8Array(wasm.memory.buffer).fill(0)
    wasm = undefined
  }
}

/**
 * Hashes input synchronously using a single-threaded SIMD128 WASM build of Argon2id v1.3.
 *
 * @param input - Input bytes (may be empty).
 * @param salt - Salt of at least 8 bytes.
 * @param memoryUseMiB - Working memory in MiB (integer between 1 and 2048).
 * @param iterationTimes - Positive uint32 iteration count.
 * @param outputByteLength - Output length in bytes (at least 4).
 * @returns Argon2ID hash.
 * @throws {CryptosuiteError} If parameters are invalid, WASM SIMD128 is
 * unavailable, memory cannot be allocated, or hashing fails.
 */
export function argon2ID(
  input: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  memoryUseMiB: number,
  iterationTimes: number,
  outputByteLength: number
): Uint8Array<ArrayBuffer> {
  if (!(input instanceof Uint8Array)) {
    throw new CryptosuiteError(
      'BUFFER_SOURCE_EXPECTED',
      'argon2ID: input must be a Uint8Array.'
    )
  }
  if (!(salt instanceof Uint8Array)) {
    throw new CryptosuiteError(
      'BUFFER_SOURCE_EXPECTED',
      'argon2ID: salt must be a Uint8Array.'
    )
  }
  void integer(input.length, 'input.length', 0, 0xffffffff)
  void integer(salt.length, 'salt.length', 8, 0xffffffff)
  void integer(memoryUseMiB, 'memoryUseMiB', 1, 2048)
  void integer(iterationTimes, 'iterationTimes', 1, 0xffffffff)
  void integer(outputByteLength, 'outputByteLength', 4, 0xffffffff)

  if (!wasm) {
    try {
      const bytes = Uint8Array.from(atob(wasmBase64), (char) =>
        char.charCodeAt(0)
      )
      wasm = new WebAssembly.Instance(new WebAssembly.Module(bytes))
        .exports as Argon2Exports
    } catch {
      throw new CryptosuiteError(
        'ALGORITHM_UNSUPPORTED',
        'argon2ID: WebAssembly SIMD128 and bulk memory support are required.'
      )
    }
  }

  const { memory, __heap_base, hash } = wasm
  const base = align(Number(__heap_base.value), 16)
  const saltOffset = align(base + input.length, 16)
  const outputOffset = align(saltOffset + salt.length, 16)
  const workspaceOffset = align(outputOffset + outputByteLength, 64)
  const workspaceLength = memoryUseMiB * 1024 * 1024
  const end = workspaceOffset + workspaceLength
  if (end > 0xffffffff) {
    throw new CryptosuiteError(
      'ARGON2ID_PARAMETERS_INVALID',
      'memory layout exceeds the WASM32 address space.'
    )
  }
  const pages = Math.ceil(end / 65536) - memory.buffer.byteLength / 65536
  try {
    if (pages > 0) void memory.grow(pages)
  } catch {
    throw new CryptosuiteError(
      'ARGON2ID_FAILED',
      'unable to allocate the requested memory.'
    )
  }

  const bytes = new Uint8Array(memory.buffer)
  try {
    void bytes.set(input, base)
    void bytes.set(salt, saltOffset)
    const status = hash(
      base,
      input.length,
      saltOffset,
      salt.length,
      0,
      0, // No secret.
      0,
      0, // No associated data.
      outputOffset,
      outputByteLength,
      memoryUseMiB * 1024,
      iterationTimes,
      1,
      workspaceOffset,
      workspaceLength
    )
    if (status !== 0) {
      throw new CryptosuiteError(
        'ARGON2ID_FAILED',
        `hashing failed with code ${status}.`
      )
    }
    const result = bytes.slice(outputOffset, outputOffset + outputByteLength)
    // C has wiped the workspace; clear the remaining input and output copies.
    void bytes.fill(0, base, workspaceOffset)
    return result
  } catch (error) {
    // A trap may leave the C stack pointer invalid. Recreate on the next call.
    void destroyArgon2IDWasm()
    if (error instanceof CryptosuiteError) throw error
    throw new CryptosuiteError('ARGON2ID_FAILED', 'hashing failed.')
  }
}
function align(value: number, alignment: number): number {
  return Math.ceil(value / alignment) * alignment
}

function integer(value: number, name: string, min: number, max: number): void {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new CryptosuiteError(
      'ARGON2ID_PARAMETERS_INVALID',
      `${name} must be an integer between ${min} and ${max}.`
    )
  }
}
