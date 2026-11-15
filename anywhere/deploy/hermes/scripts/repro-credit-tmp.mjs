#!/usr/bin/env node
// Credit-window protocol test: mimics the real client's credit behavior
// (sid=0 plaintext DATA frame carrying 4-byte LE consumed delta, sent every
// 512 KiB; sid=0 frames do not advance the obfuscation counters), pulls a
// large body from a local origin through hermes, and reports throughput so
// a stuck send-window is visible as a flatline at ~window size.
import crypto from 'node:crypto';
import WebSocket from 'ws';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, arr) => {
	if (v.startsWith('--')) a.push([v.slice(2), arr[i + 1]]);
	return a;
}, []));
const BASE = args.url ?? 'wss://127.0.0.1:8799';
const UUID = args.uuid ?? '3f0fa2a1-8c17-4c6b-9d2e-7b5a11c93041';
const key = crypto.createHash('sha256')
	.update(UUID + 'anywhere-obfuscation-v1', 'utf8').digest();
const keystream = (counter) => {
	const c = Buffer.alloc(8); c.writeBigUInt64LE(BigInt(counter));
	return crypto.createHash('sha256').update(Buffer.concat([key, c])).digest();
};
const varint = (v) => {
	if (v < 64) return Buffer.from([v]);
	if (v < 16384) return Buffer.from([0x40 | (v >> 8), v & 0xff]);
	return Buffer.from([0x80 | (v >>> 24), (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
};
const frame = (sid, flags, payload) => Buffer.concat([varint(sid), Buffer.from([flags]), varint(payload.length), payload]);
const uuidBytes = Buffer.from(UUID.replaceAll('-', ''), 'hex');
function vlessRequest(port, host, payload) {
	const addrPart = Buffer.concat([Buffer.from([1]), Buffer.from(host.split('.').map(Number))]);
	return Buffer.concat([Buffer.from([0]), uuidBytes, Buffer.from([0, 1]),
		Buffer.from([(port >> 8) & 0xff, port & 0xff]), addrPart, payload]);
}
let upCounter = 0;
const enc = (payload) => {
	const h = keystream(upCounter++);
	return Buffer.from(payload.map((b, i) => b ^ h[i % 32]));
};
let rxCounter = 0;
const dec = (payload) => {
	const h = keystream(rxCounter++);
	return Buffer.from(payload.map((b, i) => b ^ h[i % 32]));
};

const t0 = Date.now();
const T = () => `+${((Date.now() - t0) / 1000).toFixed(2)}s`;
const ws = new WebSocket(`${BASE}/${UUID}`, { rejectUnauthorized: false });
ws.binaryType = 'nodebuffer';
let buf = Buffer.alloc(0);
let total = 0, consumed = 0, creditsSent = 0, lastData = Date.now();
const readVarint = (b, off) => {
	const x = b[off];
	if ((x & 0xc0) === 0x00) return [x, off + 1];
	if ((x & 0xc0) === 0x40) return [((x & 0x3f) << 8) | b[off + 1], off + 2];
	return [((x & 0x3f) << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3], off + 4];
};
const maybeCredit = () => {
	if (consumed < 512 * 1024) return;
	const delta = Buffer.alloc(4); delta.writeUInt32LE(consumed);
	ws.send(frame(0, 0x00, delta)); // plaintext, no counter advance
	creditsSent++; consumed = 0;
};
ws.on('message', (m) => {
	buf = Buffer.concat([buf, m]);
	for (;;) {
		if (buf.length < 2) return;
		let sid, q;
		try { [sid, q] = readVarint(buf, 0); } catch { buf = Buffer.alloc(0); return; }
		if (buf.length < q + 1) return;
		const flags = buf[q++];
		let len, p;
		try { [len, p] = readVarint(buf, q); } catch { buf = Buffer.alloc(0); return; }
		if (!Number.isSafeInteger(len) || buf.length < p + len) return;
		const payload = buf.subarray(p, p + len);
		buf = buf.subarray(p + len);
		if (sid === 0) continue;
		if (flags & 0x40) { console.log(`${T()} server CLOSE`); return; }
		if (!payload.length) continue;
		const plain = dec(payload);
		total += plain.length; consumed += plain.length; lastData = Date.now();
		maybeCredit();
	}
});
await new Promise(r => ws.on('open', r));
console.log(`${T()} WS open; dial /10mb.bin`);
const req = enc(vlessRequest(9999, '192.168.50.30',
	Buffer.from('GET /10mb.bin HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n')));
ws.send(frame(1, 0x80, req));
let lastPrint = total;
for (let i = 0; i < 30; i++) {
	await new Promise(r => setTimeout(r, 1000));
	console.log(`${T()} total=${(total / 1048576).toFixed(2)}MB (+${((total - lastPrint) / 1048576).toFixed(2)}MB/s) credits=${creditsSent}`);
	lastPrint = total;
	if (total >= 10 * 1024 * 1024) { console.log('DONE — full body received, window unlocked'); break; }
	if (Date.now() - lastData > 8000) { console.log('STALL — no data for 8s'); break; }
}
ws.close();
process.exit(0);
