import { createHash, type Hash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { demand, exact, integer, object } from '../protocol/events.js';
import type { SealedSegment, SealCatalog } from '../protocol/seals.js';
import { createScan, fault } from '../run/scan.js';
import type { Ledger, LedgerSnapshot, Receipt } from '../state/ledger.js';

export interface Cursor {
  version: 1;
  offset: number;
  receipts: number;
  chain: string;
  prefix: string;
  snapshot?: LedgerSnapshot;
  tail?: { from: number; hash: string };
  seals?: SealedSegment[];
}

/** 有界恢复时允许重新读取的旧原文上限。 */
export const tailLimit = 1024 * 1024;

const emptyHash = createHash('sha256').digest('hex');
const digestPattern = /^[a-f0-9]{64}$/;
const versionPattern = /^[a-z0-9][a-z0-9._-]{0,39}$/i;

function range(value: unknown, field: string, at: number): { from: number; to: number } {
  const row = object(value, at, field);
  demand(Object.hasOwn(row, 'from') && Object.hasOwn(row, 'to'), field, at, '范围缺少起点或终点');
  const from = integer(row.from, field + '.from', at, 0, Number.MAX_SAFE_INTEGER);
  return { from, to: integer(row.to, field + '.to', at, from, Number.MAX_SAFE_INTEGER) };
}

function parseSealSegment(value: unknown, index: number): SealedSegment {
  const row = object(value, index, 'seals');
  exact(row, ['from', 'to', 'version', 'hash'], index);
  const { from, to } = range(row, 'segment', index);
  const version = row.version;
  const hash = row.hash;
  demand(typeof version === 'string' && versionPattern.test(version), 'segment.version', from, '封存段版本号不合法');
  demand(typeof hash === 'string' && digestPattern.test(hash), 'segment.hash', from, '封存段摘要必须为小写 SHA-256');
  return { from, to, version, hash };
}

function parseSnapshot(value: unknown): LedgerSnapshot {
  const row = object(value, 0, 'snapshot');
  exact(row, ['terminalOffset', 'terminalCount', 'retainedSamples', 'chain', 'receipts', 'editions'], 0);
  const receipts = row.receipts;
  const editions = row.editions;
  demand(Array.isArray(receipts) && Array.isArray(editions), 'snapshot', 0, '快照需要收据和版本数组');
  demand(receipts.length <= 6000 && editions.length <= receipts.length, 'snapshot', 0, '快照容量超限');
  const chain = row.chain;
  demand(typeof chain === 'string' && digestPattern.test(chain), 'snapshot', 0, '快照收据摘要无效');
  integer(row.terminalOffset, 'snapshot.terminalOffset', 0, 0, Number.MAX_SAFE_INTEGER);
  integer(row.terminalCount, 'snapshot.terminalCount', 0, 0, 6000);
  integer(row.retainedSamples, 'snapshot.retainedSamples', 0, 0, 80_000);
  return value as LedgerSnapshot;
}

export function parseCursor(value: unknown): Cursor {
  const row = object(value, 0, 'cursor');
  const allowed = ['version', 'offset', 'receipts', 'chain', 'prefix', 'snapshot', 'tail', 'seals'];
  demand(Object.keys(row).every(name => allowed.includes(name)), 'fields', 0, '字段与协议不符');
  demand(row.version === 1, 'version', 0, '不支持的恢复记录');
  const offset = integer(row.offset, 'offset', 0, 0, Number.MAX_SAFE_INTEGER);
  const receipts = integer(row.receipts, 'receipts', 0, 0, 6000);
  const chain = row.chain;
  const prefix = row.prefix;
  demand(typeof chain === 'string' && /^[a-f0-9]{64}$/.test(chain), 'chain', 0, '收据摘要无效');
  demand(typeof prefix === 'string' && /^[a-f0-9]{64}$/.test(prefix), 'prefix', 0, '前缀摘要无效');
  const cursor: Cursor = { version: 1, offset, receipts, chain, prefix };
  if (offset === 0) {
    demand(receipts === 0 && chain === '0'.repeat(64) && prefix === emptyHash,
      'cursor', 0, '零偏移恢复记录包含额外状态');
    demand(!('snapshot' in row) && !('tail' in row) && !('seals' in row), 'cursor', 0, '零偏移恢复记录包含额外状态');
    return cursor;
  }
  demand(receipts > 0, 'cursor', offset, '非零偏移缺少收尾记录');
  if ('snapshot' in row) {
    const snapshot = parseSnapshot(row.snapshot);
    demand(snapshot.terminalOffset === offset && snapshot.terminalCount === receipts && snapshot.chain === chain,
      'snapshot', offset, '快照与游标认可位置不一致');
    cursor.snapshot = snapshot;
  }
  if ('tail' in row) {
    const tailRow = object(row.tail, 0, 'tail');
    exact(tailRow, ['from', 'hash'], 0);
    const from = integer(tailRow.from, 'tail.from', 0, 0, offset);
    const hash = tailRow.hash;
    demand(typeof hash === 'string' && digestPattern.test(hash), 'tail.hash', from, '尾部摘要无效');
    cursor.tail = { from, hash };
  }
  if ('seals' in row) {
    const segments = row.seals;
    demand(Array.isArray(segments) && segments.length >= 1, 'seals', 0, '封存段清单不能为空');
    cursor.seals = segments.map(parseSealSegment);
  }
  // 有界恢复的三项状态必须同时存在或同时缺席；先于单项限额校验，给出准确原因。
  const bounded = [cursor.snapshot, cursor.tail, cursor.seals];
  demand(bounded.every(item => item !== undefined) || bounded.every(item => item === undefined),
    'cursor', offset, '有界恢复记录缺少快照、尾部锚点或封存段');
  if (cursor.tail) {
    demand(offset - cursor.tail.from <= tailLimit, 'tail.from', cursor.tail.from,
      '尾部锚点超过有界恢复允许的重读上限');
  }
  return cursor;
}

/**
 * 保留最后 tailLimit 个原始读取分块；摘要只统计落在已认可边界 [from, boundary) 内的字节。
 * 分块整体保留、整体淘汰，避免在边界确认前把将来才认可的字节裁掉。
 */
class TailBuffer {
  private chunks: { base: number; bytes: Uint8Array }[] = [];
  private kept: { base: number; bytes: Uint8Array }[] = [];
  private total = 0;
  private keptTotal = 0;
  private frontier = 0;
  constructor(private readonly capacity: number) {}

  add(bytes: Uint8Array, base: number): void {
    if (!bytes.length) return;
    this.chunks.push({ base, bytes: Buffer.from(bytes) });
    this.total += bytes.length;
  }

  /** 登记新认可的 [frontier, boundary) 字节；调用方保证 boundary 单调不减。 */
  acknowledge(from: number, to: number): void {
    const left = Math.max(from, this.frontier);
    if (to <= left) return;
    for (const chunk of this.chunks) {
      const end = chunk.base + chunk.bytes.length;
      const start = Math.max(chunk.base, left);
      const stop = Math.min(end, to);
      if (stop > start) {
        this.kept.push({ base: start, bytes: chunk.bytes.subarray(start - chunk.base, stop - chunk.base) });
        this.keptTotal += stop - start;
      }
    }
    this.frontier = to;
    this.evictKept();
  }

  private evictKept(): void {
    while (this.keptTotal > this.capacity && this.kept.length > 1) {
      const oldest = this.kept[0];
      this.keptTotal -= oldest.bytes.length;
      this.kept.shift();
    }
    if (this.kept.length === 1 && this.keptTotal > this.capacity) {
      const only = this.kept[0];
      const overflow = this.keptTotal - this.capacity;
      this.kept[0] = { base: only.base + overflow, bytes: only.bytes.subarray(overflow) };
      this.keptTotal -= overflow;
    }
  }

  /** 释放完全早于已认可边界的原始分块；其认可字节已切片进 kept。 */
  evict(boundary: number): void {
    while (this.chunks.length && this.chunks[0].base + this.chunks[0].bytes.length <= boundary) {
      const oldest = this.chunks.shift()!;
      this.total -= oldest.bytes.length;
    }
  }

  /** 计算已认可字节的摘要。 */
  digest(): { from: number; hash: string } {
    const hash = createHash('sha256');
    const from = this.kept[0]?.base ?? 0;
    for (const chunk of this.kept) hash.update(chunk.bytes);
    return { from, hash: hash.digest('hex') };
  }

  get length(): number { return this.keptTotal; }
}

export interface ScanMarks {
  chunk: number;
  resume?: Cursor;
  salvage?: boolean;
  stopAtCursor?: boolean;
  seals?: SealCatalog;
}

export interface ScanResult {
  ledger: Ledger;
  failure: ReturnType<typeof fault> | null;
  cursor: Cursor;
  consumed: number;
  reread: number;
  newReceipts: Receipt[];
}

/** 拒绝替换件：已封存段的版本或摘要与恢复记录不一致，并给出可重做的位置。 */
function verifyAcknowledged(catalog: SealCatalog, cursor: Cursor, through: number): void {
  const acknowledged = cursor.seals ?? [];
  for (const current of catalog.segments) {
    if (current.to > through) break;
    const prior = acknowledged.find(segment => segment.from === current.from && segment.to === current.to);
    if (!prior) {
      demand(false, 'seal-missing', current.from, '恢复点之前缺少已封存段，可从位置 ' + current.from + ' 重做');
    }
    if (prior.version !== current.version) {
      demand(false, 'seal-version', current.from,
        '封存段版本不符（旧 ' + prior.version + '，新 ' + current.version + '），拒绝续接；可从位置 ' + current.from + ' 重做');
    }
    if (prior.hash !== current.hash) {
      demand(false, 'seal-hash', current.from, '封存段摘要不符，源端已改写；拒绝续接，可从位置 ' + current.from + ' 重做');
    }
  }
}

export async function scanFile(path: string, marks: ScanMarks): Promise<ScanResult> {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stats = await file.stat();
    demand(stats.isFile(), 'file', 0, '需要普通观测文件');
    demand(Number.isInteger(marks.chunk) && marks.chunk >= 1 && marks.chunk <= 1024 * 1024, 'chunk', 0, '分块大小不合法');
    const resume = marks.resume && marks.resume.offset > 0 ? marks.resume : undefined;
    const bounded = resume?.snapshot !== undefined;
    demand(!marks.stopAtCursor || marks.resume, 'cursor', 0, '读取已验证前缀需要恢复记录');
    demand(!marks.stopAtCursor || !bounded, 'cursor', 0, '证明复核只能用完整重放游标');
    if (marks.seals) demand(bounded || !resume, 'seals', 0, '旧版游标不支持封存段有界恢复');
    if (bounded) demand(marks.seals, 'seals', 0, '有界恢复需要封存段清单');

    const state = createScan(marks.resume?.snapshot);
    const hash: Hash = createHash('sha256');
    const buffer = Buffer.alloc(marks.chunk);
    const tail = new TailBuffer(tailLimit);
    const catalog = marks.seals;
    const boundaries = new Set<number>(state.ledger.receipts.map(receipt => receipt.byteRange.to));
    let position = 0;
    let savedPosition = state.ledger.offset;
    let savedPrefix = emptyHash;
    let savedSequence = state.ledger.sequence;
    let savedChain = state.ledger.fingerprint;
    let reread = 0;
    let sealIndex = 0;
    // 同一分块可能跨过多个收尾边界，逐条登记以便封存段边界核对与尾窗切片。
    state.ledger.onBoundary = offset => {
      boundaries.add(offset);
      if (catalog) tail.acknowledge(savedPosition, offset);
      savedPosition = offset;
      savedSequence = state.ledger.sequence;
      savedChain = state.ledger.fingerprint;
    };

    function feed(chunk: Uint8Array, base: number): void {
      let error: unknown;
      if (catalog) tail.add(chunk, base);
      const before = state.ledger.offset;
      try {
        state.consume(chunk);
      } catch (cause) {
        error = cause;
      }
      const boundary = state.ledger.offset;
      if (!bounded) {
        if (boundary > before) {
          const stop = boundary - base;
          if (boundary < base) throw new Error('invalid terminal position');
          hash.update(chunk.subarray(0, stop));
          savedPrefix = hash.copy().digest('hex');
          hash.update(chunk.subarray(stop));
        } else {
          hash.update(chunk);
        }
      }
      // 未收齐批次的原始分块不进入锚点，及时释放避免随文件增长。
      if (catalog) tail.evict(savedPosition);
      if (catalog) {
        // 只核对已越过认可边界的段：其段尾必须正好是某个收尾边界。
        // 段尾落在最后认可边界之后（仍在接收或被截断）的段保持待核对，不在这里报错。
        while (sealIndex < catalog.segments.length && catalog.segments[sealIndex].to <= savedPosition) {
          const segment = catalog.segments[sealIndex];
          demand(boundaries.has(segment.to), 'seal-boundary', segment.from,
            '封存段必须结束在批次收尾边界，可从位置 ' + segment.from + ' 重做');
          sealIndex++;
        }
      }
      if (error) throw error;
    }

    async function read(maximum: number, at: number): Promise<Uint8Array> {
      const { bytesRead } = await file.read(buffer, 0, maximum, at);
      return buffer.subarray(0, bytesRead);
    }

    if (bounded && resume && catalog) {
      const expected = resume;
      verifyAcknowledged(catalog, expected, expected.offset);
      const anchor = expected.tail!;
      const need = expected.offset - anchor.from;
      demand(need <= tailLimit, 'tail.from', anchor.from, '恢复锚点超过 1 MiB 有界重读上限');
      let anchored = 0;
      while (anchored < need) {
        const length = Math.min(buffer.length, need - anchored);
        const at = anchor.from + anchored;
        const chunk = await read(length, at);
        demand(chunk.length > 0, 'short-prefix', at, '源文件短于恢复位置');
        tail.add(chunk, at);
        anchored += chunk.length;
      }
      reread = need;
      position = expected.offset;
      // 重读的锚点原文整体落在认可边界内，直接切片入尾窗。
      tail.acknowledge(anchor.from, expected.offset);
      const actual = tail.digest();
      demand(actual.from === anchor.from && actual.hash === anchor.hash,
        'prefix-mismatch', anchor.from, '恢复锚点与源文件尾部原文不符，可从位置 ' + anchor.from + ' 重做');
      savedPrefix = anchor.hash;
    } else if (resume) {
      const expected = resume;
      while (position < expected.offset) {
        const chunk = await read(Math.min(buffer.length, expected.offset - position), position);
        demand(chunk.length > 0, 'short-prefix', position, '源文件短于恢复位置');
        feed(chunk, position);
        position += chunk.length;
      }
      demand(state.reader.atBoundary() && savedPosition === expected.offset && savedSequence === expected.receipts
        && savedChain === expected.chain && savedPrefix === expected.prefix,
        'prefix-mismatch', position, '恢复记录与源文件已提交前缀不符');
    }

    let failure = null;
    try {
      while (!marks.stopAtCursor) {
        const chunk = await read(buffer.length, position);
        if (!chunk.length) break;
        feed(chunk, position);
        position += chunk.length;
      }
      state.finish();
    } catch (error) {
      if (!marks.salvage) throw error;
      failure = fault(error);
    }

    let cursor: Cursor;
    if (catalog && savedPosition > 0) {
      const anchor = tail.digest();
      // 有界游标的 prefix 即尾部锚点摘要，恢复时按 tail 复核。
      cursor = {
        version: 1, offset: savedPosition, receipts: savedSequence, chain: savedChain,
        prefix: anchor.hash,
        snapshot: state.ledger.snapshot(),
        tail: { from: anchor.from, hash: anchor.hash },
        seals: catalog.segments.filter(segment => segment.to <= savedPosition)
          .map(segment => ({...segment})),
      };
    } else {
      // 尚无认可边界时只产出零偏移游标，不携带快照/尾窗/封存段。
      cursor = { version: 1, offset: savedPosition, receipts: savedSequence, chain: savedChain, prefix: savedPrefix };
    }
    return {
      ledger: state.ledger, failure, cursor,
      consumed: state.reader.position,
      reread,
      newReceipts: state.ledger.receipts.slice(resume?.receipts ?? 0),
    };
  } finally {
    await file.close();
  }
}
