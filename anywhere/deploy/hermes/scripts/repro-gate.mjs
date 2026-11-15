#!/usr/bin/env node
// mless WS input-gate 复现工具（本地 wrangler dev 用）。
//
// 复现 2026-11-15 Foker 故障链：stream#1 大流量下行泵活跃期间，客户端发
// CLOSE#1 + 拨 stream#2，观测：
//   ① CLOSE 后 stream#1 还到多少数据（僵尸泵强度）
//   ② stream#2 的 early answer（respHeader）延迟多久（message 饿死强度）
// 评判：修复有效 = CLOSE 后 ≤2 块 + dial#2 ≤2s 应答。
//
// 用法：node scripts/repro-gate.mjs [--port 8799] [--uuid <uuid>]
// 前置：wrangler dev 已带 UUID/ADMIN 启动；origin 服务器由本脚本自起。

import http from 'node:http';
import crypto from 'node:crypto';
import WebSocket from 'ws';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, arr) => {
	if (v.startsWith('--')) a.push([v.slice(2), arr[i + 1]]);
	return a;
}, []));
const PORT = Number(args.port ?? 8799);
const UUID = args.uuid ?? '3f0fa2a1-8c17-4c6b-9d2e-7b5a11c93041';
const ORIGIN_HOST = args.origin ?? 'ipv4.download.thinkbroadband.com';


// ---------------------------------------------------------------- origin ---
// /100MB.zip：以 socket 能吃的最大速度连灌 512MB（制造服务端密集读，复现 gate 闭合）；
// /512KB.zip：立即回一个小响应。

// ------------------------------------------------------------- mless 协议 ---
const key = crypto.createHash('sha256')
	.update(UUID + 'anywhere-obfuscation-v1', 'utf8').digest();
const keystream = (counter) => {
	const c = Buffer.alloc(8); c.writeBigUInt64LE(BigInt(counter));
	return crypto.createHash('sha256').update(Buffer.concat([key, c])).digest();
};
// hermes varint：前缀长度 + 大端（0x00-0x3f 一字节；0x40 两字节；0x80 四字节；0xc0 八字节）
const varint = (v) => {
	if (v < 64) return Buffer.from([v]);
	if (v < 16384) return Buffer.from([0x40 | (v >> 8), v & 0xff]);
	return Buffer.from([0x80 | (v >>> 24), (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
};
const frame = (sid, flags, payload) => Buffer.concat([varint(sid), Buffer.from([flags]), varint(payload.length), payload]);
// vless 请求：version(1)+uuid(16)+optlen(1)+cmd(1)+port(2)+atype(1)+addr+payload
const uuidBytes = Buffer.from(UUID.replaceAll('-', ''), 'hex');
function vlessRequest(port, host, payload) {
	let addrPart;
	if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
		addrPart = Buffer.concat([Buffer.from([1]), Buffer.from(host.split('.').map(Number))]);
	} else {
		const d = Buffer.from(host, 'utf8');
		addrPart = Buffer.concat([Buffer.from([2, d.length]), d]);
	}
	return Buffer.concat([Buffer.from([0]), uuidBytes, Buffer.from([0, 1]),
		Buffer.from([(port >> 8) & 0xff, port & 0xff]), addrPart, payload]);
}

let upCounter = 0; // 每“加密的非空帧”自增；CLOSE 明文空帧不占
const enc = (payload) => {
	const h = keystream(upCounter++);
	return Buffer.from(payload.map((b, i) => b ^ h[i % 32]));
};
let rxCounter = 0;
const dec = (payload) => {
	const h = keystream(rxCounter++);
	return Buffer.from(payload.map((b, i) => b ^ h[i % 32]));
};

// ------------------------------------------------------------------ 主测 ---
const t0 = Date.now();
const T = () => `+${((Date.now() - t0) / 1000).toFixed(2)}s`;
const BASE = args.url ?? `wss://127.0.0.1:${PORT}`;
const ws = new WebSocket(`${BASE}/${UUID}`, { rejectUnauthorized: false });
ws.binaryType = 'nodebuffer';
let buf = Buffer.alloc(0);
const stats = { 1: { post: 0, postBytes: 0, last: null, total: 0 }, 2: { headAt: null, bytes: 0 }, 3: { headAt: null } };
let closeSentAt = null, dial2At = null, dial3At = null;

const readVarint = (buf, off) => {
	const b = buf[off];
	if (b === undefined) throw new Error('varint oob');
	if ((b & 0xc0) === 0x00) return [b, off + 1];
	if ((b & 0xc0) === 0x40) return [((b & 0x3f) << 8) | buf[off + 1], off + 2];
	if ((b & 0xc0) === 0x80) {
		return [((b & 0x3f) << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3], off + 4];
	}
	const hi = ((b & 0x3f) << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
	const lo = (buf[off + 4] << 24) | (buf[off + 5] << 16) | (buf[off + 6] << 8) | buf[off + 7];
	return [hi * 0x100000000 + lo, off + 8];
};

let rawMsgCount = 0;
ws.on('message', (m) => {
	const dbg = rawMsgCount < 4;
	if (dbg) console.log(`${T()} [raw#${rawMsgCount + 1}] ${m.length}B head: ${m.subarray(0, 24).toString('hex')} @123: ${m.length > 130 ? m.subarray(123, 147).toString('hex') : '-'}`);
	rawMsgCount++;
	buf = Buffer.concat([buf, m]);
	// workerd 会把相邻 send 合并进一条 ws 消息：循环解帧，严格边界。
	for (;;) {
		if (buf.length < 2) return;
		let sid, q;
		try { [sid, q] = readVarint(buf, 0); } catch { buf = Buffer.alloc(0); return; }
		if (buf.length < q + 1) return;
		const flags = buf[q++];
		let len, p;
		try { [len, p] = readVarint(buf, q); } catch { buf = Buffer.alloc(0); return; }
		if (!Number.isSafeInteger(len) || len < 0 || buf.length < p + len) {
			if (dbg) console.log(`  parse@${buf.length}: sid=${sid} flags=0x${flags?.toString(16)} len=${len} need=${p + len} have=${buf.length} -> wait`);
			return; // 等下一段
		}
		if (dbg) console.log(`  frame: sid=${sid} flags=0x${flags.toString(16)} len=${len} off=${buf.length - p - len}`);
		const payload = buf.subarray(p, p + len);
		buf = buf.subarray(p + len);
		if (sid === 0) continue;
		const s = stats[sid];
		if (!s) continue;
		if (flags & 0x40) { if (sid === 1) console.log(`${T()} [CLOSE-echo] stream#1 server CLOSE`); continue; }
		if (!payload.length) continue;
		const plain = dec(payload);
		s.total = (s.total ?? 0) + plain.length;
		if (sid === 1) {
			if (closeSentAt) { stats[1].post++; stats[1].postBytes += plain.length; stats[1].last = T(); }
		}
		if (sid === 2) { s.headAt ??= T(); s.bytes += plain.length; }
		if (sid === 3) s.headAt ??= T();
	}
});

await new Promise(r => ws.on('open', r));
console.log(`${T()} WS open`);

// dial #1 -> /100MB.zip（全速灌）
const req1 = enc(vlessRequest(80, ORIGIN_HOST, Buffer.from('GET /100MB.zip HTTP/1.1\r\nHost: o\r\n\r\n')));
ws.send(frame(1, 0x80, req1));
console.log(`${T()} dial stream#1 /100MB.zip`);

// 等 2 秒数据流建立
await new Promise(r => setTimeout(r, 2000));
console.log(`${T()} stream#1 received ${(stats[1].total / 1048576).toFixed(2)} MB so far`);

// 模拟生产慢排空：暂停 socket 读 8 秒（写不受影响），制造 workerd WS 发送积压
if (args['slow-drain'] !== undefined || args.slowDrain !== undefined) {
	console.log(`${T()} [slow-drain] pausing socket reads for 8s`);
	ws._socket.pause();
	setTimeout(() => { ws._socket.resume(); console.log(`${T()} [slow-drain] reads resumed`); }, 8000);
}

// CLOSE #1 + 立刻 dial #2 /512KB.zip + dial #3 /512KB.zip
closeSentAt = Date.now();
ws.send(frame(1, 0x40, Buffer.alloc(0)));
console.log(`${T()} CLOSE stream#1 sent`);
dial2At = Date.now();
ws.send(frame(2, 0x80, enc(vlessRequest(80, ORIGIN_HOST, Buffer.from('GET /512KB.zip HTTP/1.1\r\nHost: o\r\n\r\n')))));
console.log(`${T()} dial stream#2 /512KB.zip`);

// 观测 10 秒（逐秒打印 stream#1 进度，判断泵在 CLOSE 后是否仍在运行）
for (let i = 0; i < 10; i++) {
	await new Promise(r => setTimeout(r, 1000));
	console.log(`${T()} s1 total=${(stats[1].total / 1048576).toFixed(2)}MB post=${stats[1].post} s2=${stats[2].bytes}B`);
}
console.log('\n===== RESULT =====');
console.log(`CLOSE#1 at ${T()}`);
console.log(`stream#1 post-CLOSE chunks: ${stats[1].post} (${(stats[1].postBytes / 1024).toFixed(0)} KiB), last at ${stats[1].last ?? '-'}`);
console.log(`stream#2 head latency: ${stats[2].headAt ?? 'STARVED (>10s)'}`);
console.log(`stream#2 bytes: ${stats[2].bytes}`);
const zombie = stats[1].post > 3;
const d2s = stats[2].headAt ? parseFloat(stats[2].headAt.slice(1)) - 2.01 : 99;
const starved = stats[2].headAt === null || d2s > 3;
console.log(`\nVERDICT: zombie-pump=${zombie ? 'YES (BAD)' : 'no'}, dial-starved=${starved ? 'YES (BAD)' : 'no'}`);
process.exit(zombie || starved ? 1 : 0);
