import { createHash } from 'node:crypto';
import { demand, integer, type Begin, type Located, type Sample } from '../protocol/events.js';
import type { Bytes } from '../wire/frames.js';

export type SampleEvidence = { sample: Sample; frame: Bytes; payload: Bytes; checksum: string };

interface OpenBatch {
  opener: Begin;
  from: number;
  samples: SampleEvidence[];
  strips: Set<string>;
}

export interface Edition {
  begin: Begin;
  samples: SampleEvidence[];
  byteRange: Bytes;
  digest: string;
}

export interface Receipt {
  batch: string;
  district: string;
  observed: string;
  outcome: 'published' | 'replay' | 'cancelled';
  received: number;
  byteRange: Bytes;
  digest: string | null;
}

export const maxBatches = 6000;

export interface LedgerSnapshot {
  terminalOffset: number;
  terminalCount: number;
  retainedSamples: number;
  chain: string;
  receipts: Receipt[];
  editions: Edition[];
}

function order(left: string, right: string): number {
  return left < right ? -1 : Number(left > right);
}

function shape(begin: Begin, samples: SampleEvidence[]) {
  return { begin, samples: samples.map(item => item.sample) };
}

function identify(open: OpenBatch): string {
  return digestOf(open.opener, open.samples);
}

function digestOf(begin: Begin, samples: SampleEvidence[]): string {
  return createHash('sha256').update(JSON.stringify(shape(begin, samples))).digest('hex');
}

export class Ledger {
  private active: OpenBatch | null = null;
  private registered = new Map<string, Edition>();
  private latestByDistrict = new Map<string, Edition>();
  private terminalOffset = 0;
  private terminalCount = 0;
  private retainedSamples = 0;
  private chain = '0'.repeat(64);
  readonly receipts: Receipt[] = [];

  /** 每登记一条收尾收据时回调，给出该批次认可边界（含同一分块内的中间边界）。 */
  onBoundary: ((offset: number) => void) | null = null;

  get offset(): number { return this.terminalOffset; }
  get sequence(): number { return this.terminalCount; }
  get fingerprint(): string { return this.chain; }

  get editions(): Edition[] {
    return [...this.registered.values()];
  }

  current(district?: string): Edition[] {
    if (district !== undefined) {
      const edition = this.latestByDistrict.get(district);
      return edition ? [edition] : [];
    }
    return [...this.latestByDistrict.values()].sort((a, b) => order(a.begin.district,b.begin.district));
  }

  private record(receipt: Receipt): void {
    this.terminalCount++;
    this.terminalOffset = receipt.byteRange.to;
    this.chain = createHash('sha256').update(this.chain).update(JSON.stringify(receipt)).digest('hex');
    this.receipts.push(receipt);
    this.onBoundary?.(this.terminalOffset);
  }

  private begin(located: Located, event: Begin): void {
    const at = located.frame.from;
    demand(!this.active, 'nested-begin', at, '上一个观测批次仍在接收中');
    demand(this.terminalCount < maxBatches, 'capacity', at, '已达到本次复核上限');
    this.active = { opener: event, from: at, samples: [], strips: new Set() };
  }

  private append(open: OpenBatch, located: Located, event: Sample): void {
    const at = located.frame.from;
    const seq = open.samples.length + 1;
    demand(event.seq === seq, 'sequence', at, '观测编号不连续');
    demand(seq <= open.opener.count, 'count', at, '超过登记的观测记录数');
    demand(!open.strips.has(event.strip), 'duplicate-strip', at, '一个批次不能重复登记条带');
    open.strips.add(event.strip);
    open.samples.push({ sample: event, frame: located.frame, payload: located.payload, checksum: located.checksum });
  }

  private commit(open: OpenBatch, bytes: Bytes): void {
    demand(open.samples.length === open.opener.count, 'count', bytes.to, '已收观测数量与登记不符');
    const digest = identify(open);
    const { batch, district, observed } = open.opener;
    const previous = this.registered.get(batch);
    if (previous) {
      demand(previous.digest === digest, 'identity-conflict', bytes.to, '批次编号已经绑定不同观测');
      this.record({ batch, district, observed, byteRange: bytes, outcome: 'replay', received: open.samples.length, digest });
      return;
    }
    const current = this.latestByDistrict.get(district);
    demand(!current || current.begin.observed < observed, 'observation-order', bytes.to, '同一区域需要更新的观测时刻');
    demand(this.retainedSamples + open.samples.length <= 80_000, 'capacity', bytes.to, '已达到本次观测留存上限');
    const edition = { begin: open.opener, samples: open.samples, byteRange: bytes, digest };
    this.retainedSamples += open.samples.length;
    this.registered.set(batch, edition);
    this.latestByDistrict.set(district, edition);
    this.record({ batch, district, observed, byteRange: bytes, outcome: 'published', received: open.samples.length, digest });
  }

  apply(located: Located): void {
    const { event, frame } = located;
    if (event.kind === 'begin') { this.begin(located, event); return; }
    const open = this.active;
    demand(open && event.batch === open.opener.batch, 'batch', frame.from, '事件与当前观测批次不符');
    if (event.kind === 'sample') { this.append(open, located, event); return; }
    demand(event.count === open.samples.length, 'count', frame.from, '收尾记录数与暂存记录不一致');
    const byteRange = { from: open.from, to: frame.to };
    if (event.kind === 'commit') {
      this.commit(open, byteRange);
    } else {
      this.record({ batch: open.opener.batch, district: open.opener.district, observed: open.opener.observed,
        byteRange, received: open.samples.length, outcome: 'cancelled', digest: null });
    }
    this.active = null;
  }

  finish(at: number): void {
    demand(!this.active, 'open-batch', at, '观测流结束时仍有未提交批次');
  }

  snapshot(): LedgerSnapshot {
    return {
      terminalOffset: this.terminalOffset,
      terminalCount: this.terminalCount,
      retainedSamples: this.retainedSamples,
      chain: this.chain,
      receipts: this.receipts.map(receipt => ({...receipt, byteRange: {...receipt.byteRange}})),
      editions: this.editions.map(edition => ({
        begin: {...edition.begin},
        samples: edition.samples.map(item => ({
          sample: {...item.sample},
          frame: {...item.frame},
          payload: {...item.payload},
          checksum: item.checksum,
        })),
        byteRange: {...edition.byteRange},
        digest: edition.digest,
      })),
    };
  }

  static restore(snapshot: LedgerSnapshot): Ledger {
    demand(snapshot.terminalCount === snapshot.receipts.length, 'snapshot', 0, '快照收据数量不一致');
    demand(snapshot.terminalCount <= maxBatches, 'snapshot', 0, '快照收据数量超限');
    demand(snapshot.receipts.every((receipt, index) =>
      index === 0 || snapshot.receipts[index-1].byteRange.to <= receipt.byteRange.from),
      'snapshot', 0, '快照收据范围不按源顺序排列');
    const ledger = new Ledger();
    ledger.terminalOffset = integer(snapshot.terminalOffset, 'snapshot.offset', 0, 0, Number.MAX_SAFE_INTEGER);
    ledger.terminalCount = snapshot.terminalCount;
    ledger.retainedSamples = integer(snapshot.retainedSamples, 'snapshot.retained', 0, 0, 80_000);
    ledger.chain = snapshot.chain;
    ledger.receipts.push(...snapshot.receipts.map(receipt => ({...receipt, byteRange: {...receipt.byteRange}})));
    let retained = 0;
    for (const edition of snapshot.editions) {
      demand(!ledger.registered.has(edition.begin.batch), 'snapshot', edition.byteRange.from, '快照批次重复登记');
      demand(edition.byteRange.to <= ledger.terminalOffset, 'snapshot', edition.byteRange.from, '快照版本超出已认可位置');
      const copy: Edition = {
        begin: {...edition.begin},
        samples: edition.samples.map(item => ({
          sample: {...item.sample},
          frame: {...item.frame},
          payload: {...item.payload},
          checksum: item.checksum,
        })),
        byteRange: {...edition.byteRange},
        digest: edition.digest,
      };
      demand(copy.digest === digestOf(copy.begin, copy.samples),
        'snapshot', copy.byteRange.from, '快照版本摘要与内容不符');
      retained += copy.samples.length;
      ledger.registered.set(copy.begin.batch, copy);
      const latest = ledger.latestByDistrict.get(copy.begin.district);
      demand(!latest || latest.begin.observed < copy.begin.observed,
        'snapshot', copy.byteRange.from, '快照内同一区域观测时刻没有递增');
      ledger.latestByDistrict.set(copy.begin.district, copy);
    }
    demand(retained === ledger.retainedSamples, 'snapshot', 0, '快照留存样本数量不符');
    let chain = '0'.repeat(64);
    for (const receipt of ledger.receipts) {
      chain = createHash('sha256').update(chain).update(JSON.stringify(receipt)).digest('hex');
    }
    demand(chain === ledger.chain, 'snapshot', ledger.terminalOffset, '快照收据链与收据不符');
    return ledger;
  }
}
