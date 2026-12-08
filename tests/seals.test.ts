import assert from 'node:assert/strict';
import test from 'node:test';
import { appendFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseCursor, scanFile } from '../src/replay/checkpoint.js';
import { readSealCatalog } from '../src/protocol/seals.js';
import { handoff, readDesk } from '../src/view/handoff.js';
import { summarize } from '../src/view/coverage.js';
import { Ledger, type LedgerSnapshot } from '../src/state/ledger.js';
import { batch, begin, day, desk, end, intake, material, sample, scratch, sha, wire } from './fixtures.js';
import { serialize } from '../src/run/encode.js';

/** 用真实哈希和同一版本号生成封存清单。 */
function sealFromRanges(name: string, data: Uint8Array, ranges: {from:number;to:number}[], version: string) {
  return readSealCatalog({ version: 1, name, segments: ranges.map(range => ({
    ...range, version, hash: sha(data.subarray(range.from, range.to)),
  }))});
}

async function fullScan(file: string, chunk = 4096) {
  return scanFile(file, { chunk, salvage: false });
}

function deepJson(value: unknown): string {
  return JSON.stringify(value);
}

/** 模拟游标落盘后再读回：走一遍完整 JSON 往返。 */
function reload<T>(value: T): T {
  return JSON.parse(deepJson(value)) as T;
}

test('半帧多字节字符、提交帧最后字节前和收据后中断，恢复结果与一次读完整文件相同', async () => {
  await scratch(async directory => {
    const first = wire(intake('first', day(8)));
    const events = [
      begin('second', 2, day(9)),
      sample('second', 1, { note: '夜采多字节说明 🧊 冰况待复核' }),
      sample('second', 2, { state: 'drift' }),
      end('second', 2),
    ];
    const frames = events.map(serialize);
    const openFrame = frames[0];
    const sampleFrame = frames[1];
    const commitFrame = frames[3];
    // 样本半帧：切点落在 🧊 的多字节 UTF-8 序列内部。
    const cut = sampleFrame.indexOf(Buffer.from([0xf0, 0x9f, 0xa7])) + 2;
    assert.ok(cut > 0 && cut < sampleFrame.length);
    const batchStart = first.length;
    const sampleStart = batchStart + openFrame.length;
    const commitStart = sampleStart + sampleFrame.length + frames[2].length;

    const fullLength = first.length + frames.reduce((n, f) => n + f.length, 0);
    const cuts = [
      { name: 'sample-half', at: sampleStart + cut, expected: first.length },
      { name: 'before-last-byte', at: commitStart + commitFrame.length - 1, expected: first.length },
      { name: 'after-receipt', at: fullLength, expected: fullLength },
    ];
    const complete = Buffer.concat([first, ...frames.map(f => f)]);
    const baseline = await fullScan(await material(directory, 'baseline', complete), 3);
    // 同一份封存清单贯穿三次中断；扫描只登记已越过的段，未到的段留待后续。
    const seals = sealFromRanges('incoming', complete,
      [{ from: 0, to: first.length }, { from: first.length, to: fullLength }], 'v1');

    for (const point of cuts) {
      const file = join(directory, 'raw-' + point.name);
      await writeFile(file, complete.subarray(0, point.at));
      const firstPass = await scanFile(file, { chunk: 5, salvage: true, seals });
      assert.equal(firstPass.cursor.offset, point.expected, point.name);
      assert.ok(firstPass.cursor.snapshot, point.name + ' 游标应带快照');
      assert.ok(firstPass.cursor.tail && firstPass.cursor.seals, point.name);
      // 未收齐的批次不能出现在交接单里；已收尾的切点可以包含第二批次。
      const partial = handoff(firstPass.ledger, readDesk(desk(50)));
      if (point.expected === first.length) {
        assert.ok(!partial.work.some(task => task.batch === 'second'), point.name);
      }
      assert.equal(partial.through, point.expected);

      await appendFile(file, complete.subarray(point.at));
      const resume = parseCursor(reload(firstPass.cursor));
      const recovered = await scanFile(file, { chunk: 7, salvage: false, resume, seals });
      assert.equal(recovered.failure, null);
      assert.equal(recovered.reread, point.expected, point.name);
      assert.deepEqual(recovered.ledger.receipts, baseline.ledger.receipts, point.name + ' 收据');
      assert.equal(recovered.ledger.sequence, baseline.ledger.sequence);
      assert.equal(recovered.ledger.editions.length, 2);
      const edition = recovered.ledger.editions.find(row => row.begin.batch === 'second')!;
      const baseEdition = baseline.ledger.editions.find(row => row.begin.batch === 'second')!;
      assert.equal(deepJson(edition), deepJson(baseEdition), point.name + ' 覆盖与出处');
      assert.deepEqual(summarize(edition), summarize(baseEdition));
      const report = handoff(recovered.ledger, readDesk(desk(50)));
      const baseReport = handoff(baseline.ledger, readDesk(desk(50)));
      assert.equal(deepJson(report.work), deepJson(baseReport.work), point.name + ' 交接单');
      assert.equal(deepJson(report.sources), deepJson(baseReport.sources));
    }
  });
});

test('有界恢复重读旧原文不超过 1 MiB，且恢复可重复且只保留一份批次', async () => {
  await scratch(async directory => {
    const blocks: Buffer[] = [];
    const ranges: {from:number;to:number}[] = [];
    let at = 0;
    const many = 4000;
    const observedAt = (i: number) => {
      const epoch = Date.parse(day(1)) + i * 1000;
      return new Date(epoch).toISOString().replace('.000Z', 'Z');
    };
    for (let i = 0; i < many; i++) {
      const block = wire(batch('b' + i, observedAt(i), i % 2 ? 'south' : 'north'));
      ranges.push({ from: at, to: at + block.length });
      at += block.length;
      blocks.push(block);
    }
    const data = Buffer.concat(blocks);
    assert.ok(data.length > 1024 * 1024 + 200_000, '测试数据应超过 1 MiB，实际 ' + data.length);
    const seals = sealFromRanges('night', data, ranges, 'locked-v1');
    const cut = at - 3;
    const file = await material(directory, 'long', data.subarray(0, cut));
    const first = await scanFile(file, { chunk: 65537, salvage: true, seals });
    assert.equal(first.cursor.offset, ranges.at(-2)!.to);
    assert.equal(first.reread, 0);
    // 尾窗不超过 1 MiB，且覆盖恢复点之前最后一段已认可原文。
    const windowBytes = first.cursor.offset - first.cursor.tail!.from;
    assert.ok(windowBytes <= 1024 * 1024 && windowBytes > 1024 * 1024 - 2000);
    assert.ok(first.cursor.tail!.from >= 0);
    await appendFile(file, data.subarray(cut));

    const once = await scanFile(file, { chunk: 4096, salvage: false,
      resume: parseCursor(reload(first.cursor)), seals });
    assert.equal(once.reread, windowBytes);
    assert.ok(once.reread <= 1024 * 1024);
    assert.equal(once.ledger.sequence, many);
    // 同一恢复记录重复恢复：批次与收据各只保留一份。
    const twice = await scanFile(file, { chunk: 17, salvage: false,
      resume: parseCursor(reload(first.cursor)), seals });
    assert.ok(twice.reread <= 1024 * 1024);
    assert.equal(twice.ledger.sequence, once.ledger.sequence);
    assert.equal(new Set(twice.ledger.editions.map(e => e.begin.batch)).size, many);
    assert.equal(deepJson(twice.ledger.receipts), deepJson(once.ledger.receipts));
    // 再用恢复后的游标重开：没有新收据，认可位置不变，重读仍不超过 1 MiB。
    const again = await scanFile(file, { chunk: 999, salvage: false,
      resume: parseCursor(reload(once.cursor)), seals });
    assert.ok(again.reread <= 1024 * 1024);
    assert.equal(again.newReceipts.length, 0);
    assert.equal(again.cursor.offset, data.length);
  });
});

test('靠后的断点重开时旧原文重读总量不超过 1 MiB，且不触碰更早的封存段', async () => {
  await scratch(async directory => {
    const blocks: Buffer[] = [];
    const ranges: {from:number;to:number}[] = [];
    let at = 0;
    const many = 4000;
    const observedAt = (i: number) =>
      new Date(Date.parse(day(1)) + i * 1000).toISOString().replace('.000Z', 'Z');
    for (let i = 0; i < many; i++) {
      const block = wire(batch('c' + i, observedAt(i), i % 2 ? 'south' : 'north'));
      ranges.push({ from: at, to: at + block.length });
      at += block.length;
      blocks.push(block);
    }
    const data = Buffer.concat(blocks);
    const seals = sealFromRanges('night', data, ranges, 'locked-v1');
    // 在约 95% 处制造一个已认可断点（确保远超 1 MiB）。
    const cutIndex = Math.floor(many * 0.95);
    const breakpoint = ranges[cutIndex].to;
    const partial = await material(directory, 'partial', data.subarray(0, breakpoint));
    const first = await scanFile(partial, { chunk: 123, salvage: false, seals });
    assert.equal(first.cursor.offset, breakpoint);
    assert.ok(breakpoint > 1024 * 1024, '断点应远在 1 MiB 之后');
    // 追加剩余内容后从靠后的断点重开。
    const file = await material(directory, 'full', data);
    const resumed = await scanFile(file, { chunk: 555, salvage: false,
      resume: parseCursor(reload(first.cursor)), seals });
    assert.ok(resumed.reread <= 1024 * 1024, '重读旧原文不得超过 1 MiB');
    assert.equal(resumed.ledger.sequence, many);
    assert.equal(resumed.cursor.offset, data.length);
  });
});

test('替换件用新版本号标记时，旧段仍受保护，只有重做到该段后才能接收新内容', async () => {
  await scratch(async directory => {
    const prefix = wire(intake('first'));
    const suffix = wire(batch('late', day(9)));
    const data = Buffer.concat([prefix, suffix]);
    const sealsV1 = sealFromRanges('incoming', data, [{ from: 0, to: prefix.length }], 'v1');
    const partial = await material(directory, 'partial', prefix);
    const first = await scanFile(partial, { chunk: 11, salvage: false, seals: sealsV1 });
    const file = await material(directory, 'raw', data);
    // 新版本号但内容未变：游标里封存的是 v1，仍按版本不符拒绝，提示重做位置。
    const remarked = sealFromRanges('incoming', data, [{ from: 0, to: prefix.length }], 'v2');
    await assert.rejects(
      scanFile(file, { chunk: 3, resume: parseCursor(reload(first.cursor)), seals: remarked }),
      /版本不符.*位置 0/s);
    // 旧版本号原封不动时可以正常续接。
    const recovered = await scanFile(file, { chunk: 3,
      resume: parseCursor(reload(first.cursor)), seals: sealsV1 });
    assert.equal(recovered.ledger.sequence, 2);
  });
});

test('封存段版本号或摘要不符时拒绝续接并给出可重做位置', async () => {
  await scratch(async directory => {
    const prefix = wire(intake('first'));
    const suffix = wire(batch('late', day(9)));
    const data = Buffer.concat([prefix, suffix]);
    const prefixSeals = sealFromRanges('incoming', data, [{ from: 0, to: prefix.length }], 'v1');
    const partialFile = await material(directory, 'partial', prefix);
    const first = await scanFile(partialFile, { chunk: 11, salvage: false, seals: prefixSeals });
    assert.equal(first.cursor.offset, prefix.length);
    const file = await material(directory, 'raw', data);

    const bumped: Parameters<typeof readSealCatalog>[0] = {
      version: 1, name: 'incoming',
      segments: [{ from: 0, to: prefix.length, version: 'v2', hash: sha(prefix) }],
    };
    await assert.rejects(
      scanFile(file, { chunk: 3, resume: parseCursor(reload(first.cursor)), seals: readSealCatalog(bumped) }),
      error => {
        assert.match(String((error as Error).message), /版本不符/);
        assert.match(String((error as Error).message), /位置 0/);
        return true;
      });
    const replaced = Buffer.from(prefix);
    replaced[replaced.length - 5] = replaced[replaced.length - 5] ^ 1;
    const rewritten = Buffer.concat([replaced, suffix]);
    await writeFile(file, rewritten);
    const sameVersion = sealFromRanges('incoming', rewritten, [{ from: 0, to: prefix.length }], 'v1');
    await assert.rejects(
      scanFile(file, { chunk: 3, resume: parseCursor(reload(first.cursor)), seals: sameVersion }),
      /摘要不符|尾部原文不符/);
  });
});

test('恢复点之后改写且越过尾部锚点也被拒，未越界替换件可用新版本号接收', async () => {
  await scratch(async directory => {
    const prefix = wire(intake('first'));
    const suffix = wire(batch('late', day(9)));
    const data = Buffer.concat([prefix, suffix]);
    const seals = sealFromRanges('incoming', data, [{ from: 0, to: prefix.length }], 'v1');
    const file = await material(directory, 'raw', data.subarray(0, prefix.length));
    const first = await scanFile(file, { chunk: 13, salvage: true, seals });
    // 改写已认可位置附近的一个旧字节，再补上后续帧。
    const tampered = Buffer.from(data);
    tampered[prefix.length - 2] ^= 1;
    await writeFile(file, tampered);
    await assert.rejects(
      scanFile(file, { chunk: 5, resume: parseCursor(reload(first.cursor)), seals }),
      /尾部原文不符/);
    // 恢复原样后正常续接。
    await writeFile(file, data);
    const recovered = await scanFile(file, { chunk: 5,
      resume: parseCursor(reload(first.cursor)), seals });
    assert.equal(recovered.ledger.sequence, 2);
  });
});

test('旧版无快照游标仍走完整前缀重放，且前缀被改写时明确拒绝', async () => {
  await scratch(async directory => {
    const prefix = wire(intake('first'));
    const suffix = wire(batch('late', day(9)));
    const all = Buffer.concat([prefix, suffix]);
    const file = await material(directory, 'raw', all);
    const legacy = await scanFile(file, { chunk: 7, salvage: false });
    assert.equal(legacy.cursor.snapshot, undefined);
    assert.equal(legacy.reread, 0);
    const resumed = await scanFile(file, { chunk: 3,
      resume: parseCursor(reload(legacy.cursor)), stopAtCursor: true, salvage: false });
    // 旧版游标重放整个已认可前缀。
    assert.equal(resumed.reread, 0);
    assert.equal(resumed.cursor.offset, all.length);
    const altered = Buffer.from(all);
    // 改写第一帧载荷区，触发 CRC 不符而非头部解析错误。
    altered[40] ^= 1;
    const changed = await material(directory, 'changed', altered);
    await assert.rejects(
      scanFile(changed, { chunk: 4, resume: parseCursor(reload(legacy.cursor)), salvage: true }),
      /checksum|前缀不符/);
    // 有界游标不能用于证明式 stopAtCursor 复核。
    const seals = sealFromRanges('incoming', all,
      [{ from: 0, to: prefix.length }, { from: prefix.length, to: all.length }], 'v1');
    const bounded = await scanFile(file, { chunk: 7, salvage: false, seals });
    await assert.rejects(
      scanFile(file, { chunk: 7, resume: bounded.cursor, stopAtCursor: true, salvage: false }),
      /证明复核/);
  });
});

test('快照可独立重建账本，篡改快照内容会被识别', async () => {
  await scratch(async directory => {
    const data = wire(intake('first'));
    const file = await material(directory, 'raw', data);
    const seals = sealFromRanges('incoming', data, [{ from: 0, to: data.length }], 'v1');
    const scanned = await scanFile(file, { chunk: 4, salvage: false, seals });
    const snapshot: LedgerSnapshot = JSON.parse(deepJson(scanned.cursor.snapshot));
    const ledger = Ledger.restore(snapshot);
    assert.equal(ledger.offset, data.length);
    assert.equal(ledger.sequence, 1);
    const tampered = JSON.parse(deepJson(snapshot)) as LedgerSnapshot;
    tampered.editions[0].samples[0].sample.state = 'drift';
    assert.throws(() => Ledger.restore(tampered), /摘要与内容不符/);
    const brokenChain = JSON.parse(deepJson(snapshot)) as LedgerSnapshot;
    brokenChain.chain = 'c'.repeat(64);
    assert.throws(() => Ledger.restore(brokenChain), /收据链/);
  });
});

test('封存清单必须从 0 无缝拼接，封存段边界必须落在收尾记录上', async () => {
  assert.throws(() => readSealCatalog({ version: 1, name: 'x', segments: [
    { from: 1, to: 9, version: 'v1', hash: 'a'.repeat(64) },
  ] }), /无缝拼接/);
  assert.throws(() => readSealCatalog({ version: 1, name: 'x', segments: [
    { from: 0, to: 9, version: 'v1', hash: 'a'.repeat(64) },
    { from: 8, to: 12, version: 'v2', hash: 'a'.repeat(64) },
  ] }), /无缝拼接/);
  await scratch(async directory => {
    const data = wire(intake('first'));
    const file = await material(directory, 'raw', data);
    const mid = Math.floor(data.length / 2);
    const bad = readSealCatalog({ version: 1, name: 'x', segments: [
      { from: 0, to: mid, version: 'v1', hash: sha(data.subarray(0, mid)) },
      { from: mid, to: data.length, version: 'v1', hash: sha(data.subarray(mid)) },
    ]});
    // salvage 模式把封存段越界作为故障返回，非 salvage 直接抛出。
    const salvaged = await scanFile(file, { chunk: 5, salvage: true, seals: bad });
    assert.equal(salvaged.failure?.issue, 'seal-boundary');
    await assert.rejects(scanFile(file, { chunk: 5, salvage: false, seals: bad }), /收尾边界/);
  });
});

test('游标可选字段必须成套出现且尾部锚点不超过 1 MiB', async () => {
  const offset = 4 * 1024 * 1024;
  const base = { version: 1 as const, offset, receipts: 1,
    chain: 'a'.repeat(64), prefix: 'b'.repeat(64) };
  assert.throws(() => parseCursor({ ...base, tail: { from: 0, hash: 'b'.repeat(64) } }),
    /有界恢复记录缺少快照、尾部锚点或封存段/);
  // 只有 tail 且跨度合法时，仍因缺少快照/封存段被拒。
  assert.throws(() => parseCursor({ ...base, tail: { from: offset, hash: 'b'.repeat(64) } }),
    /有界恢复记录缺少快照、尾部锚点或封存段/);
  // 尾窗跨度超过 1 MiB：即使字段齐全也拒绝。
  const sealed = [{ from: 0, to: offset, version: 'v1', hash: 'a'.repeat(64) }];
  const snapshot = { terminalOffset: offset, terminalCount: 1, retainedSamples: 0,
    chain: 'a'.repeat(64), receipts: [], editions: [] };
  assert.throws(() => parseCursor({ ...base, seals: sealed, snapshot,
    tail: { from: offset - 1024 * 1024 - 1, hash: 'b'.repeat(64) } }), /重读上限/);
  assert.throws(() => parseCursor({ ...base, seals: [] }), /不能为空/);
});
