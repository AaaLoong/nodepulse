// Spec-compliant QR Code Matrix & SVG generator (Byte mode, ECC L, Versions 1..15)

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}

const gfMul = (a: number, b: number) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

const polyMul = (p: Uint8Array, q: Uint8Array) => {
  const r = new Uint8Array(p.length + q.length - 1);
  for (let i = 0; i < p.length; i++) {
    for (let j = 0; j < q.length; j++) r[i + j] ^= gfMul(p[i], q[j]);
  }
  return r;
};

const rsGen = (deg: number) => {
  let g = new Uint8Array([1]);
  for (let i = 0; i < deg; i++) g = polyMul(g, new Uint8Array([1, EXP[i]]));
  return g;
};

const rsRem = (data: Uint8Array, deg: number) => {
  const gen = rsGen(deg);
  const res = new Uint8Array(deg);
  for (let i = 0; i < data.length; i++) {
    const f = data[i] ^ res[0];
    for (let j = 0; j < deg - 1; j++) res[j] = res[j + 1] ^ gfMul(gen[j + 1], f);
    res[deg - 1] = gfMul(gen[deg], f);
  }
  return res;
};

const VTABLE: Array<[number, number, number, number, number[]] | null> = [
  null,
  [1, 26, 7, 1, []],
  [2, 44, 10, 1, [6, 18]],
  [3, 70, 15, 1, [6, 22]],
  [4, 100, 20, 1, [6, 26]],
  [5, 134, 26, 1, [6, 30]],
  [6, 172, 18, 2, [6, 34]],
  [7, 196, 20, 2, [6, 22, 38]],
  [8, 242, 24, 2, [6, 24, 42]],
  [9, 292, 30, 2, [6, 26, 46]],
  [10, 346, 18, 4, [6, 28, 50]],
  [11, 404, 20, 4, [6, 30, 54]],
  [12, 466, 24, 4, [6, 32, 58]],
  [13, 532, 26, 4, [6, 34, 62]],
  [14, 581, 30, 4, [6, 26, 46, 66]],
  [15, 655, 22, 6, [6, 26, 48, 70]],
];

const VER_BITS: Record<number, number> = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
  11: 0x0bbf6,
  12: 0x0c762,
  13: 0x0d847,
  14: 0x0e60d,
  15: 0x0f928,
};

const FMT_L0 = 0x77c4;

export function encodeQrMatrix(str: string): Uint8Array[] | null {
  const bytes = new TextEncoder().encode(str);
  let ver = 0;
  for (let v = 1; v < VTABLE.length; v++) {
    const entry = VTABLE[v];
    if (!entry) continue;
    const [, tot, ec, nb] = entry;
    const dataCap = tot - ec * nb;
    const hdrBits = 4 + (v <= 9 ? 8 : 16);
    if (Math.ceil((hdrBits + bytes.length * 8) / 8) <= dataCap) {
      ver = v;
      break;
    }
  }
  if (!ver) return null;
  const entry = VTABLE[ver]!;
  const [, tot, ec, nb, align] = entry;
  const dataCap = tot - ec * nb;
  const bits: number[] = [];
  const push = (val: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, ver <= 9 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  for (let i = 0; i < 4 && bits.length < dataCap * 8; i++) bits.push(0);
  while (bits.length % 8) bits.push(0);
  const data = new Uint8Array(dataCap);
  for (let i = 0; i < bits.length / 8; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    data[i] = b;
  }
  const pads = [0xec, 0x11];
  for (let i = bits.length / 8, p = 0; i < dataCap; i++, p ^= 1) data[i] = pads[p];

  const shortBlocks = nb - (dataCap % nb);
  const shortLen = Math.floor(dataCap / nb);
  const dBlocks: Uint8Array[] = [];
  const eBlocks: Uint8Array[] = [];
  let off = 0;
  for (let i = 0; i < nb; i++) {
    const len = shortLen + (i >= shortBlocks ? 1 : 0);
    const blk = data.slice(off, off + len);
    off += len;
    dBlocks.push(blk);
    eBlocks.push(rsRem(blk, ec));
  }
  const code: number[] = [];
  const maxD = shortLen + (shortBlocks < nb ? 1 : 0);
  for (let i = 0; i < maxD; i++) for (const b of dBlocks) if (i < b.length) code.push(b[i]);
  for (let i = 0; i < ec; i++) for (const b of eBlocks) code.push(b[i]);

  const sz = ver * 4 + 17;
  const mat = Array.from({ length: sz }, () => new Uint8Array(sz));
  const fn = Array.from({ length: sz }, () => new Uint8Array(sz));
  const setFn = (r: number, c: number, v: number | boolean) => {
    if (r >= 0 && r < sz && c >= 0 && c < sz) {
      mat[r][c] = v ? 1 : 0;
      fn[r][c] = 1;
    }
  };
  const finder = (r0: number, c0: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= sz || c < 0 || c >= sz) continue;
        const v =
          dr >= 0 &&
          dr <= 6 &&
          dc >= 0 &&
          dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFn(r, c, v);
      }
    }
  };
  finder(0, 0);
  finder(0, sz - 7);
  finder(sz - 7, 0);
  for (let i = 8; i < sz - 8; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }
  for (const r of align) {
    for (const c of align) {
      if (fn[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFn(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }
  for (let i = 0; i <= 8; i++) {
    if (!fn[8][i]) setFn(8, i, 0);
    if (!fn[i][8]) setFn(i, 8, 0);
  }
  for (let i = 0; i < 8; i++) {
    setFn(8, sz - 1 - i, 0);
    setFn(sz - 1 - i, 8, 0);
  }
  setFn(sz - 8, 8, 1);
  if (ver >= 7) {
    const vb = VER_BITS[ver];
    for (let i = 0; i < 18; i++) {
      const bit = (vb >> i) & 1;
      setFn(Math.floor(i / 3), sz - 11 + (i % 3), bit);
      setFn(sz - 11 + (i % 3), Math.floor(i / 3), bit);
    }
  }
  let bi = 0;
  for (let c = sz - 1; c > 0; c -= 2) {
    if (c === 6) c--;
    const up = ((sz - 1 - c) / 2) % 2 === 0;
    for (let k = 0; k < sz; k++) {
      const r = up ? sz - 1 - k : k;
      for (let dx = 0; dx < 2; dx++) {
        const cc = c - dx;
        if (fn[r][cc]) continue;
        const bit = bi < code.length * 8 ? (code[bi >> 3] >> (7 - (bi & 7))) & 1 : 0;
        bi++;
        mat[r][cc] = bit ^ ((r + cc) % 2 === 0 ? 1 : 0);
      }
    }
  }
  for (let i = 0; i < 6; i++) setFn(8, i, (FMT_L0 >> (14 - i)) & 1);
  setFn(8, 7, (FMT_L0 >> 8) & 1);
  setFn(8, 8, (FMT_L0 >> 7) & 1);
  setFn(7, 8, (FMT_L0 >> 6) & 1);
  for (let i = 0; i < 6; i++) setFn(5 - i, 8, (FMT_L0 >> (5 - i)) & 1);
  for (let i = 0; i < 8; i++) setFn(8, sz - 8 + i, (FMT_L0 >> (7 - i)) & 1);
  for (let i = 0; i < 7; i++) setFn(sz - 1 - i, 8, (FMT_L0 >> (14 - i)) & 1);
  return mat;
}

export function buildQrSvgPath(str: string): { viewBox: number; path: string } | null {
  const m = encodeQrMatrix(str);
  if (!m) return null;
  const n = m.length;
  const pad = 2;
  const viewBox = n + pad * 2;
  let path = "";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (m[r][c]) path += `M${c + pad},${r + pad}h1v1h-1z`;
    }
  }
  return { viewBox, path };
}
