export function argon2id(
  input: Uint8Array,
  salt: Uint8Array,
  memoryUseMiB: number,
  iterationTimes: number,
  outputByteLength: number
): Uint8Array<ArrayBuffer> {}
