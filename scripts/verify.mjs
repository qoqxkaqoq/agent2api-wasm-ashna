#!/usr/bin/env node
// 校验已构建的 Agent2API 插件 ZIP（无需重新编译，可直接用于 GitHub Releases 附件验收）。
// 用法：node scripts/verify.mjs [path/to/plugin.zip]

import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  MAX_ZIP_BYTES,
  TARGET,
  sha256Hex,
  validateOriginEntry,
  validatePackManifest,
  validateWasmManifest,
  verifyAbiModule,
  zipReadVerified,
} from './lib.mjs'

const root = resolve(fileURLToPath(new URL('..', import.meta.url)))
const targetPath = process.argv[2]
  ? resolve(process.argv[2])
  : resolve(root, `dist/agent2api-wasm-ashna-0.1.0-${TARGET}.zip`)

if (!existsSync(targetPath)) throw new Error(`找不到待校验的 ZIP：${targetPath}`)
const zipBytes = readFileSync(targetPath)
if (zipBytes.length > MAX_ZIP_BYTES) throw new Error('ZIP 超过 24 MiB 上限')

const shaFile = `${targetPath}.sha256`
if (existsSync(shaFile)) {
  const expected = readFileSync(shaFile, 'utf8').trim().split(/\s+/)[0]?.toLowerCase()
  const actual = sha256Hex(zipBytes)
  if (expected !== actual) throw new Error(`SHA-256 侧车文件不匹配：期望 ${expected}，实际 ${actual}`)
  console.log(`[ok] .sha256 匹配：${actual}`)
}

const files = zipReadVerified(zipBytes)
console.log(`[ok] ZIP 结构与 CRC32 校验通过，共 ${files.size} 个文件`)

for (const required of ['pack.json', 'wasm.json']) {
  if (!files.has(required)) throw new Error(`ZIP 根目录缺少 ${required}`)
}

const pack = JSON.parse(files.get('pack.json').toString('utf8'))
validatePackManifest(pack)
if (pack.signature !== undefined) {
  if (pack.signature.algorithm !== 'ed25519' || typeof pack.signature.value !== 'string') {
    throw new Error('pack.json signature 格式无效')
  }
}

const wasmSpec = JSON.parse(files.get('wasm.json').toString('utf8'))
validateWasmManifest(wasmSpec, pack.providers[0].id)
for (const origin of wasmSpec.origins) validateOriginEntry(origin)

const entryPath = pack.entry[TARGET]
if (!files.has(entryPath)) throw new Error(`ZIP 中缺少 entry 声明的入口文件：${entryPath}`)

const abi = verifyAbiModule(files.get(entryPath))
console.log(`[ok] WASM ABI/导入导出校验通过（import 模块：${[...new Set(abi.imports.map(i => i.module))].join(', ')}）`)

// 严格白名单：ZIP 内只能有 pack.json、wasm.json、entry、icons 目录下受支持的图标和 licenses/ 下文本许可。
const iconPrefix = typeof pack.icons === 'string' ? `${pack.icons.replace(/\/$/, '')}/` : null
const iconExt = new Set(['.png', '.webp', '.jpg', '.jpeg', '.svg'])
const licExt = new Set(['.txt', '.md', '.json'])
for (const [name, data] of files) {
  if (name === 'pack.json' || name === 'wasm.json' || name === entryPath) continue
  if (iconPrefix && name.startsWith(iconPrefix)) {
    const ext = name.slice(name.lastIndexOf('.')).toLowerCase()
    if (!iconExt.has(ext) || data.length === 0 || data.length > 2 * 1024 * 1024) {
      throw new Error(`图标文件不合规：${name}`)
    }
    continue
  }
  if (name.startsWith('licenses/') && !name.slice('licenses/'.length).includes('/')) {
    const ext = name.slice(name.lastIndexOf('.')).toLowerCase()
    if (!licExt.has(ext) || data.length === 0 || data.length > 256 * 1024) {
      throw new Error(`许可文件不合规：${name}`)
    }
    continue
  }
  throw new Error(`ZIP 含有非预期的文件路径：${name}`)
}

console.log(`全部校验通过：${targetPath}（${zipBytes.length} 字节）`)
