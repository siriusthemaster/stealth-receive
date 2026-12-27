import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { keccak_256 } from "@noble/hashes/sha3";

export function strip0x(h: string): string {
  return String(h).replace(/^0x/i, "");
}

export function toHex(bytes: Uint8Array, prefixed = true): string {
  const h = bytesToHex(bytes);
  return prefixed ? `0x${h}` : h;
}

export function parseHex(h: string): Uint8Array {
  const raw = strip0x(h);
  if (raw.length % 2 !== 0 || (raw.length > 0 && !/^[0-9a-fA-F]+$/.test(raw))) {
    throw new Error("invalid hex");
  }
  return hexToBytes(raw);
}

export function isHexBytes(h: string, bytes: number): boolean {
  return new RegExp(`^0x[0-9a-fA-F]{${bytes * 2}}$`).test(h);
}

export function concat(...arrs: Uint8Array[]): Uint8Array {
  const n = arrs.reduce((a, b) => a + b.length, 0);
  const o = new Uint8Array(n);
  let i = 0;
  for (const a of arrs) {
    o.set(a, i);
    i += a.length;
  }
  return o;
}

export function keccak256(data: Uint8Array | string): Uint8Array {
  return keccak_256(typeof data === "string" ? parseHex(data) : data);
}

export function checksumAddress(addr: string): string {
  const hex = strip0x(addr).toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(hex)) throw new Error("invalid address");
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(hex)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const nibble = parseInt(hash[i]!, 16);
    out += nibble >= 8 ? hex[i]!.toUpperCase() : hex[i];
  }
  return out;
}

export function pad32(hex: string): string {
  return strip0x(hex).padStart(64, "0");
}

export function selector(sig: string): string {
  return "0x" + bytesToHex(keccak_256(new TextEncoder().encode(sig)).slice(0, 4));
}

export function encodeBytesTail(hex: string): string {
  const b = strip0x(hex);
  parseHex(b);
  const len = b.length / 2;
  const padded = b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  return pad32(len.toString(16)) + padded;
}

export function decodeBytesAt(dataHex: string, offsetBytes: number): string {
  const d = strip0x(dataHex);
  parseHex(d);
  const at = offsetBytes * 2;
  if (!Number.isSafeInteger(offsetBytes) || offsetBytes < 0 || at + 64 > d.length) {
    throw new Error("invalid ABI bytes offset");
  }
  const len = Number(BigInt("0x" + d.slice(at, at + 64)));
  if (!Number.isSafeInteger(len) || at + 64 + len * 2 > d.length) {
    throw new Error("invalid ABI bytes length");
  }
  return "0x" + d.slice(at + 64, at + 64 + len * 2);
}
