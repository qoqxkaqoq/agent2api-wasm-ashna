import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs'
import { extname, isAbsolute, join, relative } from 'node:path'
import { deflateRawSync, inflateRawSync } from 'node:zlib'

export const TARGET = 'wasm32-unknown-unknown'
export const MAX_WASM_BYTES = 16 * 1024 * 1024
export const MAX_ZIP_BYTES = 24 * 1024 * 1024

// 与 Agent2API v3.7.7 wasm/manifest.rs 的 KNOWN_MANIFEST_FIELDS / CAPABILITIES / 依赖规则保持一致。
export const KNOWN_MANIFEST_FIELDS = new Set([
  'abi', 'requires', 'origins', 'account_origin', 'desktop_launch', 'managed_login',
  'webview_capture', 'desktop_credentials', 'managed_task', 'helpers', 'memory_mib',
  'concurrency', 'concurrency_hard_limit', 'sanitize_rules', 'verified',
])

export const CAPABILITIES = new Set([
  'http.v1', 'http.timeout.v1', 'websocket.v1', 'accounts.cas.v1', 'settings.v1', 'sessions.v1',
  'clock.v1', 'random.v1', 'locks.v1', 'catalog.v1', 'chat.stream.v1',
  'login.forms.v1', 'checkin.rolling.v1', 'errors.v1', 'accounts.identity.v1',
  'catalog.accounts.v1', 'state.v1', 'resources.v1', 'images.v1', 'tasks.v1',
  'login.interaction.v1', 'login.callback.v1', 'login.captcha.geetest.v1', 'login.captcha.alicom4.v1', 'native.helpers.v1',
  'settings.schema.v1', 'login.sms.v1', 'login.sms.alicom4.v1', 'login.device.v1', 'resources.fetch-public.v1', 'protocol.convert.v1',
  'http.account-origin.v1', 'runtime.platform.v1', 'verification.account.v1', 'verification.claim.v1',
  'runtime.architecture.v1', 'runtime.client-fingerprint.v1', 'request.context.v1',
  'login.managed.v1', 'login.loopback.v1', 'login.captcha.aliyun.v1',
  'resources.inbound-images.v1', 'login.desktop.chatglm.v1', 'http.catpaw-turn.v1',
  'claim.doubao-tasks.v1', 'http.managed-task.v1',
  'http.codearts-session.v1', 'login.codearts.v1', 'desktop.credentials.v1', 'http.doubao-turn.v1',
  'crypto.deepseek-pow.v1', 'crypto.monkeycode-cap.v1', 'crypto.pow.v1',
  'desktop.launch.v1', 'resources.cookie-file.v1', 'credential.kiro-external-refresh.v1',
  'antigravity.acp.v1', 'login.webview-capture.v1', 'desktop.credentials.declarative.v1',
])

const CAPABILITY_DEPENDENCIES = [
  ['request.context.v1', ['chat.stream.v1']],
  ['http.timeout.v1', ['http.v1']],
  ['http.doubao-turn.v1', ['http.v1', 'http.timeout.v1', 'accounts.cas.v1', 'chat.stream.v1', 'request.context.v1']],
  ['http.codearts-session.v1', ['http.v1', 'http.timeout.v1', 'accounts.cas.v1', 'chat.stream.v1']],
  ['login.codearts.v1', ['login.forms.v1', 'sessions.v1']],
  ['desktop.launch.v1', ['accounts.cas.v1']],
  ['antigravity.acp.v1', ['accounts.cas.v1', 'chat.stream.v1', 'catalog.v1', 'login.forms.v1']],
  ['desktop.credentials.v1', ['accounts.cas.v1', 'login.forms.v1', 'native.helpers.v1']],
  ['desktop.credentials.declarative.v1', ['accounts.cas.v1', 'login.forms.v1']],
  ['login.webview-capture.v1', ['login.forms.v1']],
  ['http.managed-task.v1', ['http.v1', 'accounts.cas.v1', 'chat.stream.v1', 'request.context.v1']],
  ['crypto.deepseek-pow.v1', ['http.v1', 'http.timeout.v1', 'accounts.cas.v1', 'chat.stream.v1', 'clock.v1']],
  ['crypto.monkeycode-cap.v1', ['http.v1', 'http.timeout.v1', 'accounts.cas.v1', 'clock.v1']],
  ['http.catpaw-turn.v1', ['http.v1', 'http.timeout.v1', 'accounts.cas.v1', 'chat.stream.v1', 'request.context.v1']],
  ['http.account-origin.v1', ['http.v1', 'accounts.cas.v1']],
  ['settings.schema.v1', ['settings.v1']],
  ['resources.fetch-public.v1', ['resources.v1']],
  ['credential.kiro-external-refresh.v1', ['accounts.cas.v1', 'accounts.identity.v1', 'locks.v1']],
  ['resources.cookie-file.v1', ['accounts.cas.v1', 'login.forms.v1']],
  ['resources.inbound-images.v1', ['resources.v1', 'chat.stream.v1']],
  ['login.desktop.chatglm.v1', ['login.forms.v1', 'accounts.cas.v1']],
  ['catalog.accounts.v1', ['catalog.v1', 'accounts.cas.v1']],
  ['accounts.identity.v1', ['accounts.cas.v1']],
  ['claim.doubao-tasks.v1', ['accounts.cas.v1', 'accounts.identity.v1', 'http.v1', 'http.timeout.v1']],
  ['verification.account.v1', ['accounts.cas.v1', 'state.v1']],
  ['verification.claim.v1', ['verification.account.v1']],
  ['login.interaction.v1', ['login.forms.v1', 'state.v1']],
  ['login.sms.v1', ['login.forms.v1', 'http.v1']],
  ['login.sms.alicom4.v1', ['login.sms.v1']],
  ['login.device.v1', ['login.sms.v1']],
  ['login.captcha.geetest.v1', ['login.interaction.v1']],
  ['login.captcha.alicom4.v1', ['login.interaction.v1']],
  ['login.managed.v1', ['login.forms.v1', 'state.v1']],
  ['login.loopback.v1', ['login.managed.v1']],
]

const RESERVED_TLDS = new Set([
  'local', 'localhost', 'internal', 'invalid', 'test', 'example', 'onion', 'corp', 'lan', 'arpa', 'localdomain', 'home',
])

const COMMON_PUBLIC_SECOND_LEVELS = new Set([
  'ac', 'ad', 'biz', 'co', 'com', 'ed', 'edu', 'firm', 'gen', 'go', 'gob', 'gouv', 'gov',
  'gr', 'id', 'ind', 'info', 'lg', 'mil', 'mod', 'ne', 'net', 'nhs', 'nic', 'nom', 'or',
  'org', 'police', 'priv', 'pro', 'sch', 'web',
])

const EXTRA_PUBLIC_SUFFIXES = new Set([
  'eu.org', 'uk.com', 'us.com', 'de.com', 'cn.com', 'jpn.com', 'gb.com', 'br.com',
  'ru.com', 'sa.com', 'za.com', 'qc.com', 'no.com', 'se.com', 'hu.com', 'uy.com',
  'ar.com', 'kr.com',
])

const SHARED_HOSTING_SUFFIXES = [
  'github.io', 'githubusercontent.com', 'gitlab.io', 'bitbucket.io', 'workers.dev',
  'pages.dev', 'r2.dev', 'trycloudflare.com', 'vercel.app', 'netlify.app', 'herokuapp.com',
  'onrender.com', 'fly.dev', 'railway.app', 'deno.dev', 'zeabur.app', 'koyeb.app',
  'hf.space', 'huggingface.co', 'glitch.me', 'repl.co', 'pythonanywhere.com', 'surge.sh',
  'appspot.com', 'web.app', 'firebaseapp.com', 'googleapis.com', 'run.app', 'cloudfunctions.net',
  'amazonaws.com', 'cloudfront.net', 'azurewebsites.net', 'azureedge.net', 'windows.net',
  'cloudapp.net', 'aliyuncs.com', 'myhuaweicloud.com', 'huaweicloud-agentarts.com', 'myqcloud.com',
  'tencentcloudapi.com', 'ngrok.io', 'ngrok-free.app', 'localtunnel.me', 'nip.io', 'sslip.io',
  'xip.io', 'b-cdn.net', 'fastly.net', 'akamaized.net', 'edgekey.net', 'cloudflare.net',
]

export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

export function assertSafeRelativePath(path) {
  if (typeof path !== 'string' || !path || isAbsolute(path) || /[\\:\0]/.test(path)) {
    throw new Error(`包内路径不合法：${path}`)
  }
  if (path.startsWith('/') || path.endsWith('/') || path.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new Error(`包内路径不是规范的相对文件路径：${path}`)
  }
}

function validDnsLabel(label) {
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
}

function validateWildcardBase(base) {
  const labels = base.split('.')
  if (labels.length < 2 || labels.some(l => !validDnsLabel(l))) {
    throw new Error(`通配来源的域名不合法：https://*.${base}`)
  }
  const tld = labels[labels.length - 1]
  if (RESERVED_TLDS.has(tld)) throw new Error(`通配来源顶级域被保留：https://*.${base}`)
  if (labels[labels.length - 1].length === 2) {
    const second = labels.length === 2 ? labels[0] : (labels.length === 3 ? null : null)
    if (labels.length === 2 && COMMON_PUBLIC_SECOND_LEVELS.has(second)) {
      throw new Error(`通配来源不能覆盖公共二级后缀：https://*.${base}`)
    }
  }
  if (EXTRA_PUBLIC_SUFFIXES.has(labels.slice(-2).join('.'))) {
    throw new Error(`通配来源不能覆盖公共二级后缀：https://*.${base}`)
  }
  for (const suffix of SHARED_HOSTING_SUFFIXES) {
    if (base === suffix || base.endsWith(`.${suffix}`)) {
      throw new Error(`通配来源不能基于共享托管/云后缀：https://*.${base}（S3 请声明精确桶来源）`)
    }
  }
  // 必须至少有主域 + TLD 两级且不含连字符开头等，避免 *.com 之类宽泛通配。
  if (labels.length < 2 || labels[labels.length - 2].length < 2) {
    throw new Error(`通配来源范围过大：https://*.${base}`)
  }
}

export function validateOriginEntry(origin) {
  if (typeof origin !== 'string' || origin.length === 0 || origin.length > 512 || origin !== origin.trim()) {
    throw new Error(`origins 条目格式无效：${String(origin)}`)
  }
  if (origin.startsWith('https://*.')) {
    if (origin.slice('https://'.length).includes(':')) throw new Error(`通配来源仅匹配默认 443 端口，不能写端口：${origin}`)
    const base = origin.slice('https://*.'.length)
    validateWildcardBase(base)
    if (origin !== `https://*.${base.toLowerCase()}` || origin !== origin.toLowerCase()) {
      throw new Error(`通配来源请使用小写规范形式：https://*.${base.toLowerCase()}`)
    }
    return
  }
  if (origin.includes('*')) {
    throw new Error(`origins 仅支持精确 HTTPS 来源或 https://*.<域名> 单级通配：${origin}`)
  }
  let url
  try {
    url = new URL(origin)
  } catch {
    throw new Error(`origins 不是有效 URL：${origin}`)
  }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password
    || url.search || url.hash || url.pathname !== '/' || url.origin !== origin) {
    throw new Error(`精确来源必须是规范的 https://host[:port]（不含路径/query/末尾斜杠）：${origin}`)
  }
}

/// 将 ASHNA_EXTRA_ORIGINS 中的单项规范化为裸 origin（自动去路径、去 :443、主机小写），仅允许精确 HTTPS。
export function normalizeExtraOrigin(item) {
  const trimmed = item.trim()
  if (!trimmed) return null
  let url
  try {
    url = new URL(trimmed)
  } catch {
    throw new Error(`ASHNA_EXTRA_ORIGINS 中存在无法解析的地址：${trimmed}`)
  }
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password || url.search || url.hash) {
    throw new Error(`ASHNA_EXTRA_ORIGINS 仅接受精确 https://host[:port]（不接受通配、http 或凭据）：${trimmed}`)
  }
  const normalized = url.origin
  validateOriginEntry(normalized)
  return normalized
}

export function mergeExtraOrigins(baseOrigins, extraEnv) {
  const list = []
  for (const item of baseOrigins) {
    if (!list.includes(item)) list.push(item)
  }
  if (typeof extraEnv === 'string' && extraEnv.trim()) {
    for (const raw of extraEnv.split(/[,\s]+/).filter(Boolean)) {
      const normalized = normalizeExtraOrigin(raw)
      if (normalized && !list.includes(normalized)) list.push(normalized)
    }
  }
  return list
}

export function validatePackManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('pack.json 必须是 JSON 对象')
  }
  if (typeof manifest.id !== 'string' || !manifest.id.trim()) throw new Error('pack.json 缺少 id')
  if (typeof manifest.name !== 'string' || !manifest.name.trim()) throw new Error('pack.json 缺少 name')
  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+/.test(manifest.version)) {
    throw new Error('pack.json version 必须是语义化版本')
  }
  if (manifest.protocol !== 1) throw new Error('pack.json protocol 必须为 1')
  if (!Array.isArray(manifest.providers) || manifest.providers.length !== 1) {
    throw new Error('独立第三方包必须在 pack.json 中只声明 1 个 provider')
  }
  const provider = manifest.providers[0]
  if (!provider || typeof provider.id !== 'string' || !provider.id.trim()) {
    throw new Error('providers[0].id 无效')
  }
  if (manifest.ui && (!Array.isArray(manifest.ui) || manifest.ui.length > 0)) {
    throw new Error('本提供商包不支持声明非空 ui 页面')
  }
  if (!manifest.entry || typeof manifest.entry !== 'object' || Array.isArray(manifest.entry)) {
    throw new Error('pack.json 缺少 entry 对象')
  }
  const entryKeys = Object.keys(manifest.entry)
  if (entryKeys.length !== 1 || entryKeys[0] !== TARGET) {
    throw new Error(`独立 WASM 包的 entry 只能包含 ${TARGET} 一个目标`)
  }
  assertSafeRelativePath(manifest.entry[TARGET])
  if (!manifest.entry[TARGET].endsWith('.wasm')) throw new Error('entry 文件扩展名必须是 .wasm')
  if (manifest.min_app_version !== undefined) {
    if (typeof manifest.min_app_version !== 'string' || !/^\d+\.\d+\.\d+/.test(manifest.min_app_version)) {
      throw new Error('min_app_version 必须是语义化版本字符串')
    }
  }
  if (manifest.signature !== undefined) {
    // 签名仅在打包阶段按当前内容重新生成；外部传入的自造签名一律不信任。
  }
}

export function validateWasmManifest(spec, expectedProviderId) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw new Error('wasm.json 必须是 JSON 对象')
  for (const key of Object.keys(spec)) {
    if (!KNOWN_MANIFEST_FIELDS.has(key)) throw new Error(`wasm.json 含有宿主不允许的未知顶层字段：${key}`)
  }
  if (spec.abi !== 1) throw new Error('wasm.json abi 必须为 1')
  if (!Array.isArray(spec.requires) || spec.requires.some(r => typeof r !== 'string')) {
    throw new Error('wasm.json requires 必须是字符串数组')
  }
  const unique = new Set(spec.requires)
  if (unique.size !== spec.requires.length) throw new Error('wasm.json requires 存在重复能力声明')
  for (const cap of spec.requires) {
    if (!CAPABILITIES.has(cap)) throw new Error(`wasm.json 声明了宿主不支持的能力：${cap}`)
  }
  for (const [cap, deps] of CAPABILITY_DEPENDENCIES) {
    if (spec.requires.includes(cap)) {
      for (const dep of deps) {
        if (!spec.requires.includes(dep)) throw new Error(`Wasm 能力 ${cap} 缺少依赖声明 ${dep}`)
      }
    }
  }
  if (!Array.isArray(spec.origins)) throw new Error('wasm.json origins 必须是数组')
  if (spec.origins.length > 32) throw new Error('wasm.json origins 数量超过宿主上限 32')
  for (const origin of spec.origins) validateOriginEntry(origin)

  const memory = spec.memory_mib === undefined ? 128 : spec.memory_mib
  if (!Number.isInteger(memory) || memory < 8 || memory > 256) {
    throw new Error('wasm.json memory_mib 必须在 8–256 之间')
  }
  const concurrency = spec.concurrency === undefined ? 8 : spec.concurrency
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 4096) {
    throw new Error('wasm.json concurrency 必须在 1–4096 之间')
  }
  if (expectedProviderId) {
    // 与握手要求一致的核心能力约束。
    if (expectedProviderId !== 'ashna') throw new Error(`本构建脚本仅用于 ashna 插件，provider id 收到：${expectedProviderId}`)
  }
}

export function collectIcons(source, directory) {
  if (directory == null) return []
  if (typeof directory !== 'string' || !directory || isAbsolute(directory) || /[\\:\0]/.test(directory)
    || directory.split('/').some(part => !part || part === '.' || part === '..')) {
    throw new Error('pack.json 的 icons 必须是包内相对目录')
  }
  const root = realpathSync(source)
  const folder = join(root, directory)
  if (!existsSync(folder) || !lstatSync(folder).isDirectory()) throw new Error('插件声明的图标目录不存在或不是普通目录')
  const location = relative(root, realpathSync(folder))
  if (isAbsolute(location) || location.split(/[\\/]/).includes('..')) throw new Error('图标目录不能指向插件目录之外')
  const extensions = new Set(['.png', '.webp', '.jpg', '.jpeg', '.svg'])
  const files = []
  let hasCover = false
  const walk = current => {
    for (const item of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, item.name)
      if (item.isSymbolicLink() || /[\\:\0]/.test(item.name)) throw new Error('图标目录不能包含链接或非法文件名')
      if (item.isDirectory()) {
        walk(path)
      } else if (item.isFile() && extensions.has(extname(item.name).toLowerCase())) {
        const size = lstatSync(path).size
        if (size === 0 || size > 2 * 1024 * 1024) throw new Error(`图标不能为空或超过 2 MiB：${item.name}`)
        files.push([relative(root, path).split('\\').join('/'), readFileSync(path)])
        if (current === folder) hasCover = true
      }
    }
  }
  walk(folder)
  if (!hasCover) throw new Error('图标目录根下缺少可显示的图片（logo.svg / logo.png 等）')
  return files.sort(([a], [b]) => a.localeCompare(b))
}

export function collectLicenses(source) {
  const folder = join(source, 'licenses')
  if (!existsSync(folder)) return []
  const folderInfo = lstatSync(folder)
  if (folderInfo.isSymbolicLink() || !folderInfo.isDirectory()) throw new Error('许可目录必须是包内普通目录')
  const files = []
  let total = 0
  for (const item of readdirSync(folder, { withFileTypes: true })) {
    if (!item.isFile() || item.isSymbolicLink() || /[\\:\0]/.test(item.name)
      || !['.txt', '.md', '.json'].includes(extname(item.name).toLowerCase())) {
      throw new Error('许可目录只能包含普通文本许可文件（.txt/.md/.json）')
    }
    const path = join(folder, item.name)
    const size = lstatSync(path).size
    total += size
    if (size === 0 || size > 256 * 1024 || total > 2 * 1024 * 1024 || files.length >= 64) {
      throw new Error('许可文件为空或超过打包大小限制')
    }
    files.push([`licenses/${item.name}`, readFileSync(path)])
  }
  return files.sort(([a], [b]) => a.localeCompare(b))
}

function crc32Table() {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let c = i
    for (let bit = 0; bit < 8; bit++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
    table[i] = c >>> 0
  }
  return table
}
const CRC_TABLE = crc32Table()

export function crc32(bytes) {
  let crc = 0xffffffff
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}

export function zipWrite(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const [path, data] of entries) {
    assertSafeRelativePath(path)
    const name = Buffer.from(path, 'utf8')
    const packed = deflateRawSync(data, { level: 9 })
    const crc = crc32(data)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0x800, 6) // UTF-8 文件名
    local.writeUInt16LE(8, 8) // deflate
    local.writeUInt16LE(33, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(packed.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(name.length, 26)
    locals.push(local, name, packed)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(0x314, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0x800, 8)
    central.writeUInt16LE(8, 10)
    central.writeUInt16LE(33, 14)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(packed.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38)
    central.writeUInt32LE(offset, 42)
    centrals.push(central, name)
    offset += local.length + name.length + packed.length
  }
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(centrals.reduce((sum, item) => sum + item.length, 0), 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, ...centrals, end])
}

/// 读取 ZIP 中央目录并逐项解压校验 CRC32 与大小；拒绝重复路径、穿越路径、符号链接与数据描述符欺骗。
export function zipReadVerified(bytes) {
  if (bytes.length < 22) throw new Error('ZIP 文件过小，不是有效归档')
  const eocdOffset = bytes.length - 22
  if (bytes.readUInt32LE(eocdOffset) !== 0x06054b50) throw new Error('ZIP 缺少 EOCD 记录（可能损坏或含尾部附加数据）')
  if (bytes.readUInt16LE(eocdOffset + 4) !== 0 || bytes.readUInt16LE(eocdOffset + 6) !== 0) {
    throw new Error('不支持多分卷 ZIP')
  }
  const countDisk = bytes.readUInt16LE(eocdOffset + 8)
  const count = bytes.readUInt16LE(eocdOffset + 10)
  const centralSize = bytes.readUInt32LE(eocdOffset + 12)
  const centralOffset = bytes.readUInt32LE(eocdOffset + 16)
  if (countDisk !== count || centralOffset + centralSize > eocdOffset) throw new Error('ZIP 中央目录偏移或条目数不一致')

  const files = new Map()
  let cursor = centralOffset
  for (let i = 0; i < count; i++) {
    if (cursor + 46 > bytes.length || bytes.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`ZIP 中央目录第 ${i} 项签名无效`)
    }
    const flags = bytes.readUInt16LE(cursor + 8)
    const method = bytes.readUInt16LE(cursor + 10)
    const crc = bytes.readUInt32LE(cursor + 16)
    const compressedSize = bytes.readUInt32LE(cursor + 20)
    const uncompressedSize = bytes.readUInt32LE(cursor + 24)
    const nameLen = bytes.readUInt16LE(cursor + 28)
    const extraLen = bytes.readUInt16LE(cursor + 30)
    const commentLen = bytes.readUInt16LE(cursor + 32)
    const externalAttr = bytes.readUInt32LE(cursor + 38)
    const localOffset = bytes.readUInt32LE(cursor + 42)
    const name = bytes.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8')
    cursor += 46 + nameLen + extraLen + commentLen

    assertSafeRelativePath(name)
    if (files.has(name)) throw new Error(`ZIP 内存在重复文件路径：${name}`)
    const unixMode = (externalAttr >>> 16) & 0xffff
    if ((unixMode & 0o170000) === 0o120000) throw new Error(`ZIP 不允许包含符号链接：${name}`)
    if (flags & 0x1) throw new Error(`ZIP 不允许加密条目：${name}`)
    if (method !== 8 && method !== 0) throw new Error(`ZIP 使用了不支持的压缩方法 ${method}：${name}`)

    if (localOffset + 30 > bytes.length || bytes.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`ZIP 本地文件头偏移无效：${name}`)
    }
    const localNameLen = bytes.readUInt16LE(localOffset + 26)
    const localExtraLen = bytes.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + localNameLen + localExtraLen
    if (dataStart + compressedSize > bytes.length) throw new Error(`ZIP 条目数据越界：${name}`)
    const packed = bytes.subarray(dataStart, dataStart + compressedSize)
    const data = method === 8 ? inflateRawSync(packed) : Buffer.from(packed)
    if (data.length !== uncompressedSize || crc32(data) !== crc) {
      throw new Error(`ZIP 条目解压大小或 CRC32 校验失败：${name}`)
    }
    files.set(name, data)
  }
  return files
}

function readVarUint(bytes, state) {
  let result = 0n
  let shift = 0n
  for (let i = 0; i < 10; i++) {
    if (state.pos >= state.end) throw new Error('WASM LEB128 编码截断')
    const byte = bytes[state.pos++]
    result |= BigInt(byte & 0x7f) << shift
    if ((byte & 0x80) === 0) return result
    shift += 7n
  }
  throw new Error('WASM LEB128 编码超长')
}

function readU32(bytes, state) {
  return Number(readVarUint(bytes, state))
}

function readName(bytes, state) {
  const len = readU32(bytes, state)
  if (len > state.end - state.pos) throw new Error('WASM 字符串长度越界')
  const text = bytes.subarray(state.pos, state.pos + len).toString('utf8')
  state.pos += len
  return text
}

function skipLimits(bytes, state) {
  const flags = readU32(bytes, state)
  const is64 = (flags & 0x4) !== 0
  const readN = is64 ? () => readVarUint(bytes, state) : () => readU32(bytes, state)
  readN()
  if (flags & 0x1) readN()
}

/// 纯 JS 解析 WASM 二进制段：检查魔数/版本并提取 import / export 列表，不依赖外部工具。
export function inspectWasm(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 8 || !bytes.subarray(0, 8).equals(Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]))) {
    throw new Error('文件不是合法的 WebAssembly v1 二进制模块')
  }
  const imports = []
  const exports = []
  let pos = 8
  while (pos < bytes.length) {
    const id = bytes[pos++]
    const outer = { pos, end: bytes.length }
    const size = readU32(bytes, outer)
    const sectionEnd = outer.pos + size
    if (sectionEnd > bytes.length) throw new Error(`WASM section ${id} 长度越界`)
    const state = { pos: outer.pos, end: sectionEnd }
    if (id === 2) {
      const count = readU32(bytes, state)
      for (let i = 0; i < count; i++) {
        const mod = readName(bytes, state)
        const name = readName(bytes, state)
        const kind = bytes[state.pos++]
        if (kind === 0) readU32(bytes, state)
        else if (kind === 1) { state.pos += 1; skipLimits(bytes, state) }
        else if (kind === 2) skipLimits(bytes, state)
        else if (kind === 3) state.pos += 2
        else if (kind === 4) { readU32(bytes, state); readU32(bytes, state) }
        else throw new Error(`未知 WASM import kind：${kind}`)
        if (state.pos > state.end) throw new Error('WASM import 条目超出 section 边界')
        imports.push({ module: mod, name, kind })
      }
    } else if (id === 7) {
      const count = readU32(bytes, state)
      for (let i = 0; i < count; i++) {
        const name = readName(bytes, state)
        const kind = bytes[state.pos++]
        const index = readU32(bytes, state)
        exports.push({ name, kind, index })
      }
    }
    pos = sectionEnd
  }
  return { imports, exports }
}

export function verifyAbiModule(bytes) {
  if (bytes.length > MAX_WASM_BYTES) {
    throw new Error(`WASM 体积 ${bytes.length} 超过宿主 16 MiB 上限`)
  }
  const { imports, exports } = inspectWasm(bytes)
  for (const imp of imports) {
    if (imp.module !== 'agent2api') {
      throw new Error(`WASM 引入了非 agent2api 的外部模块「${imp.module}」（禁止 WASI/env 依赖，发现于 ${imp.module}.${imp.name}）`)
    }
  }
  const requiredExports = [
    ['memory', 2],
    ['a2a_abi_version', 0],
    ['a2a_message_limit', 0],
    ['a2a_alloc', 0],
    ['a2a_call', 0],
  ]
  for (const [name, kind] of requiredExports) {
    if (!exports.some(e => e.name === name && e.kind === kind)) {
      throw new Error(`WASM 缺少必需导出：${name}（kind=${kind}）`)
    }
  }
  return { imports, exports }
}
