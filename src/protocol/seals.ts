import { demand, exact, integer, key, object } from './events.js';

export interface SealedSegment {
  from: number;
  to: number;
  version: string;
  hash: string;
}

export interface SealCatalog {
  name: string;
  segments: SealedSegment[];
}

const digestPattern = /^[a-f0-9]{64}$/;
const versionPattern = /^[a-z0-9][a-z0-9._-]{0,39}$/i;
const maxSegments = 4096;
const maxOffset = 10 ** 15;

export function parseSegment(value: unknown, index: number): SealedSegment {
  const row = object(value, index, 'segment');
  exact(row, ['from', 'to', 'version', 'hash'], index);
  const from = integer(row.from, 'segment.from', index, 0, maxOffset - 1);
  const to = integer(row.to, 'segment.to', index, from + 1, maxOffset);
  const version = row.version;
  const hash = row.hash;
  demand(typeof version === 'string' && versionPattern.test(version),
    'segment.version', index, '封存段版本号不合法');
  demand(typeof hash === 'string' && digestPattern.test(hash),
    'segment.hash', index, '封存段摘要必须为小写 SHA-256');
  return { from, to, version, hash };
}

export function readSealCatalog(value: unknown): SealCatalog {
  const row = object(value, 0, 'seals');
  exact(row, ['version', 'name', 'segments'], 0);
  demand(row.version === 1, 'version', 0, '不支持的封存清单版本');
  const segments = row.segments;
  demand(Array.isArray(segments) && segments.length >= 1 && segments.length <= maxSegments,
    'segments', 0, '封存段数量超过范围');
  const entries = segments.map(parseSegment);
  let next = 0;
  for (const segment of entries) {
    demand(segment.from === next, 'segments', segment.from, '封存段必须从 0 起无缝拼接且不得重叠');
    next = segment.to;
  }
  return { name: key(row.name, 'name', 0), segments: entries };
}
