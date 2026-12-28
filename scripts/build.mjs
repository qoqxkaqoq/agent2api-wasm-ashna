#!/usr/bin/env node
// AshnaAI Agent2API WASM 插件自包含构建打包脚本（零 npm 依赖）。
//
// 用法：
//   node scripts/build.mjs                    # 编译 release WASM 并打包到 dist/
//   node scripts/build.mjs --no-build         # 跳过 cargo build，直接打包现有 release WASM
//   node scripts/build.mjs --out <目录>       # 指定输出目录
//
// 可选环境变量：
//   ASHNA_EXTRA_ORIGINS       逗号或空白分隔的精确 S3 来源（如 https://bucket.s3.us-east-1.amazonaws.com）
//                             会同时写入编译期 option_env! 和打包后的 wasm.json origins，开启原生 S3 PUT 直传。
//   AGENT2API_WASM_SIGNING_KEY / AGENT2API_WASM_SIGNING_KEY_ID   可选 Ed25519 私钥文件路径与 keyId（签名格式同官方）。

import { execFileSync } from 'node:child_process'
import { createPrivateKey, sign } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  MAX_ZIP_BYTES,
  TARGET,
  assertSafeRelativePath,
  collectIcons,
  collectLicenses,
  mergeExtraOrigins,
  sha256Hex,
  validatePackManifest,
  validateWasmManifest,
  verifyAbiModule,
  zipReadVerified,
  zipWrite,
} from './lib.mjs'

const root = resolve(fileURLToPath(new URL('..', import.meta.url)))
const args = process.argv.slice(2)
const skipBuild = args.includes('--no-build')
const outFlagIdx = args.indexOf('--out')
const outputDir = outFlagIdx >= 0 && args[outFlagIdx + 1]
  ? resolve(root, args[outFlagIdx + 1])
  : (process.env.AGENT2API_WASM_OUTPUT_DIR ? resolve(root, process.env.AGENT2API_WASM_OUTPUT_DIR) : join(root, 'dist'))

const packManifest = JSON.parse(readFileSync(join(root, 'pack.json'), 'utf8'))
validatePackManifest(packManifest)
const providerId = packManifest.providers[0].id

const wasmManifest = JSON.parse(readFileSync(join(root, 'wasm.json'), 'utf8'))
// 合并 ASHNA_EXTRA_ORIGINS 到打包清单（wasm.json 基础文件保持干净）。
wasmManifest.origins = mergeExtraOrigins(wasmManifest.origins, process.env.ASHNA_EXTRA_ORIGINS)
validateWasmManifest(wasmManifest, providerId)

const effectiveExtraOrigins = wasmManifest.origins.filter(o => !['https://app.ashna.ai', 'https://api.ashna.ai'].includes(o))
const cargoEnv = { ...process.env, ASHNA_EXTRA_ORIGINS: effectiveExtraOrigins.join(',') }

const cargoArgs = ['build', '--target', TARGET, '--release']
if (existsSync(join(root, 'Cargo.lock'))) cargoArgs.push('--locked')

if (!skipBuild) {
  console.log(`[build] cargo ${cargoArgs.join(' ')}`)
  execFileSync('cargo', cargoArgs, { cwd: root, stdio: 'inherit', env: cargoEnv })
}

const crateWasm = join(root, 'target', TARGET, 'release', 'agent2api_wasm_ashna.wasm')
if (!existsSync(crateWasm)) throw new Error(`找不到编译产物：${crateWasm}`)
const moduleBytes = readFileSync(crateWasm)
const abiInfo = verifyAbiModule(moduleBytes)

const entryPath = packManifest.entry[TARGET]
assertSafeRelativePath(entryPath)

// pack.json 清理：去除未定义/空 ui 与外部预置签名；若指定了签名私钥再按官方载荷重新签名。
const packOut = { ...packManifest }
delete packOut.ui
delete packOut.signature

const wasmBytes = Buffer.from(`${JSON.stringify(wasmManifest, null, 2)}\n`, 'utf8')
const packBytes = () => Buffer.from(`${JSON.stringify(packOut, null, 2)}\n`, 'utf8')

if (process.env.AGENT2API_WASM_SIGNING_KEY) {
  const keyId = process.env.AGENT2API_WASM_SIGNING_KEY_ID
  if (!keyId) throw new Error('签名时必须设置 AGENT2API_WASM_SIGNING_KEY_ID，不能冒用官方签名')
  // 官方签名载荷中 wasm 哈希对应打包进 ZIP 的 wasm.json 字节；pack.json 计算时含 signature 字段吗？
  // 与官方 build.mjs 一致：先在不含 signature 的 manifest 上计算非 signature 字段（官方代码在设置 manifest.signature 前拼装 payload）。
  const providers = packOut.providers
    .map(item => `${item.id}:${item.order || 0}:${item.default_enabled === false ? 0 : 1}`)
    .sort()
    .join(',')
  const entries = Object.entries(packOut.entry)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join(',')
  const payload = `agent2api-pack-v1\nid=${packOut.id}\nversion=${packOut.version}\nprotocol=${packOut.protocol}\ntarget=${TARGET}\nproviders=${providers}\nentry=${entries}\nbinary=${sha256Hex(moduleBytes)}\nui=\nwasm=${sha256Hex(wasmBytes)}\n`
  const privateKey = createPrivateKey(readFileSync(process.env.AGENT2API_WASM_SIGNING_KEY))
  packOut.signature = {
    algorithm: 'ed25519',
    keyId,
    target: TARGET,
    value: sign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64'),
  }
}

const icons = collectIcons(root, packOut.icons)
const licenses = collectLicenses(root)
const entries = [
  ['pack.json', packBytes()],
  ['wasm.json', wasmBytes],
  [entryPath, moduleBytes],
  ...icons,
  ...licenses,
]

const seen = new Set()
for (const [name] of entries) {
  assertSafeRelativePath(name)
  if (seen.has(name)) throw new Error(`打包文件列表存在重复路径：${name}`)
  seen.add(name)
}

const zipBytes = zipWrite(entries)
if (zipBytes.length > MAX_ZIP_BYTES) {
  throw new Error(`ZIP 体积 ${zipBytes.length} 超过 24 MiB 上限`)
}

// 立即回读校验 ZIP 完整性。
const verified = zipReadVerified(zipBytes)
if (verified.size !== entries.length) throw new Error('回读 ZIP 文件数不一致')
for (const [name, data] of entries) {
  if (!verified.get(name)?.equals(data)) throw new Error(`回读 ZIP 内容不一致：${name}`)
}

mkdirSync(outputDir, { recursive: true })
const zipName = `${packOut.id}-${packOut.version}-${TARGET}.zip`
const zipFile = join(outputDir, zipName)
writeFileSync(zipFile, zipBytes)
writeFileSync(`${zipFile}.sha256`, `${sha256Hex(zipBytes)}  ${zipName}\n`, 'utf8')

const importModules = [...new Set(abiInfo.imports.map(i => i.module))]
console.log(`\n打包完成：${zipFile}`)
console.log(`  ZIP 大小：${zipBytes.length} 字节（上限 ${MAX_ZIP_BYTES}）`)
console.log(`  WASM 大小：${moduleBytes.length} 字节（SHA-256 ${sha256Hex(moduleBytes)}）`)
console.log(`  WASM import 模块：${importModules.join(', ') || '(无)'}，共 ${abiInfo.imports.length} 项导入（全部来自 agent2api）`)
console.log(`  origins（${wasmManifest.origins.length}）：${wasmManifest.origins.join(', ')}`)
console.log(`  包类型：${packOut.signature ? '已签名' : '未签名的本地开发包（主程序允许安装，界面标黄提示）'}`)
