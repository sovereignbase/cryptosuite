import { test, expect } from '@playwright/test'

test('standalone Argon2id SIMD WASM entry point', async ({ page }) => {
  await page.goto('/')
  const result = await page.evaluate(async () => {
    const { argon2ID, destroyArgon2IDWasm } =
      await import('/dist/argon2ID/index.js')
    const input = new TextEncoder().encode('password')
    const salt = new TextEncoder().encode('somesalt')
    const key = argon2ID(input, salt, 1, 1, 32)
    destroyArgon2IDWasm()
    const second = argon2ID(input, salt, 1, 1, 32)
    destroyArgon2IDWasm()
    const hex = (bytes) =>
      Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
    return {
      first: hex(key),
      second: hex(second),
      input: new TextDecoder().decode(input),
    }
  })
  expect(result).toEqual({
    first: 'c8e9aedc956f6a7dff0a4d42940df628623f328ea1235005abac933c57093e23',
    second: 'c8e9aedc956f6a7dff0a4d42940df628623f328ea1235005abac933c57093e23',
    input: 'password',
  })
})

test('cryptosuite browser suite', async ({ page }) => {
  await page.goto('/')
  const summary = await page.evaluate(async () => {
    const { Cryptographic } = await import('/dist/index.js')
    const { runCryptosuiteRuntimeSuite } = await import('/runtime-suite.mjs')
    return await runCryptosuiteRuntimeSuite(Cryptographic)
  })

  expect(summary.failed).toBe(0)
  expect(summary.passed).toBe(summary.total)
})
