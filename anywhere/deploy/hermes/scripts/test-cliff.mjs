// mless 悬崖（transport EOF 风暴）复现 + 参数二分工具。
//
// ── 故障指纹 ─────────────────────────────────────────────────────────────
// 客户端日志出现 "ws: peer closed mid-frame" + "transport EOF"（slot 的 ws
// 被服务端关闭，该 slot 全部流陪葬，重连后数秒内再次 EOF 的循环）。mid-frame
// 断开 = 连接在 ws 帧刷到一半时被关——workerd 的自动关闭行为（types 文档：
// "If the data can't be sent ... the socket is closed automatically"），
// 而不是路径上的 RST（RST 会打 "recv error: Connection reset"）。
//
// ── 根因链 ───────────────────────────────────────────────────────────────
// ws 消息越大 → 发给慢消费者（debug 构建 = 解密/解码慢，排空速率低）时单条
// 消息的 flush 时间越长 → 越过 workerd 的容忍线 → 自动关闭。与发送窗口深度
// 无关（窗口 1MB 和 192KB 的死亡率几乎一样——这是确认"按消息"而非"按队列"
// 的关键实验）；与 CPU limit 无关（服务端 CPU 只跟字节量走，与客户端快慢无
// 关，且本地 33MB/s 高吞吐不会触发）。修复 = 下行Grain包字节 64KB→32KB
// （flush 时间减半）+ 发送窗口 192KB 兜底 + grain 背压重试。
//
// ── 排查方法论（下次照此流程）────────────────────────────────────────────
// 1. 免 TUN 复现：socks5-only 配置起 debug 客户端（无需 root、不碰系统路由），
//    curl --proxy socks5h://127.0.0.1:PORT 并发大文件驱动真实 worker，
//    RUST_LOG=anywhere=debug,anywhere::outbound::mless=trace 落盘。
//    指纹核对：curl partial/timeout + "transport EOF" 计数 + EOF 是否成对
//    同秒（成对 = 各 slot 缓冲同步越限，单发 = 网络/其它因素）。
// 2. 本地 workerd：deploy/hermes 下 .dev.vars 加 DEBUG=1（否则 log() 全部
//    静默），npx wrangler dev --port 8787（[dev] local_protocol=https），
//    本脚本用 wss://127.0.0.1:8787 + rejectUnauthorized:false。origin 用
//    python http.server 9999（截断复现）或 scripts/endless 之类的无限源
//    （背压存活测试，不触发 origin FIN）。
// 3. 慢消费模拟：socket.pause() 制造真 TCP 背压（= debug 排空慢）。注意
//    早期版本用"message 事件里 return"模拟——那是丢消息不是背压，无效。
// 4. 参数二分：改 transport-ws.ts 的 发送窗口字节/窗口轮询毫秒、state.ts 的
//    下行Grain包字节 → wrangler dev 热重载 → 重跑本脚本。判据：SURVIVED =
//    参数安全；WS CLOSED = 越线。状态.ts 注释里记录了当时的结论和原因。
// 5. 服务端日志关键行（DEBUG=1 时）："下行Grain send 背压拒绝"（缓冲压到
//    阈值，重试兜底在工作）/ "[WS发送] send 失败" / "[connectStreams] 读取
//    结束 reads/totalBytes"（与客户端收到的字节数对账，差值 = 丢失量）。
//    生产上同等信息：dash 开 Workers Logs + 变量 DEBUG=1。
//
// ── 用法 ─────────────────────────────────────────────────────────────────
//   node scripts/test-cliff.mjs [--base wss://127.0.0.1:8787] [--chunk 65536]
//        [--slow-s 30]（慢消费持续秒数）
//   前置：本地 origin（http.server 9999 + 大文件）或可用的无限源。
//   判读：SURVIVED = 当前参数在慢消费者下安全；WS CLOSED = 越线，调小
//   消息/窗口后重跑。
//
// ── 历史结论（2026-11-19）───────────────────────────────────────────────
// 64KB 消息 + 慢排空 = 分钟级必死（窗口 1MB/192KB 都救不了）；32KB + 192KB
// 窗口 = 25s 持续背压 + 恢复 33MB/s，零中断。另见 forward.ts connectStreams
// 的 FIN 排水（BYOB 提前 done 截断，同日发现，独立修复）。
import crypto from 'node:crypto';
import WebSocket from 'ws';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, arr) => {
	if (v.startsWith('--')) a.push([v.slice(2), arr[i + 1]]);
	return a;
}, []));
const BASE = args.base ?? 'wss://127.0.0.1:8787';
const UUID = args.uuid ?? '3f0fa2a1-8c17-4c6b-9d2e-7b5a11c93041';
const CHUNK = Number(args.chunk ?? 65536);
const SLOW_S = Number(args['slow-s'] ?? 30);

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
let total = 0, consumed = 0, creditsSent = 0;
let dead = false;
const readVarint = (b, off) => {
	const x = b[off];
	if ((x & 0xc0) === 0x00) return [x, off + 1];
	if ((x & 0xc0) === 0x40) return [((x & 0x3f) << 8) | b[off + 1], off + 2];
	return [((x & 0x3f) << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3], off + 4];
};
const maybeCredit = () => {
	if (consumed < CHUNK) return;
	const delta = Buffer.alloc(4); delta.writeUInt32LE(consumed);
	ws.send(frame(0, 0x00, delta));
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
		if (flags & 0x40) { console.log(`${T()} server CLOSE (total=${total})`); dead = true; return; }
		if (!payload.length) continue;
		const plain = dec(payload);
		total += plain.length; consumed += plain.length;
		maybeCredit();
	}
});
const die = (why) => {
	if (dead) return;
	dead = true;
	console.log(`${T()} *** ${why} total=${(total/1048576).toFixed(2)}MB credits=${creditsSent} — 悬崖复现`);
	process.exit(2);
};
ws.on('close', (code) => {
	if (total >= 60 * 1024 * 1024) {
		console.log(`${T()} *** server CLOSE at ${(total / 1048576).toFixed(2)}MB — 完整（FIN 后排水成功）`);
		process.exit(0);
	}
	die(`WS CLOSED code=${code} total=${(total / 1048576).toFixed(2)}MB — 截断!`);
});
ws.on('error', (e) => console.log(`${T()} ws error: ${e.message}`));
ws.on('open', () => console.log(`${T()} WS open`));
await new Promise(r => ws.on('open', r));
console.log(`${T()} dial 10mb.bin; chunk=${CHUNK}; slow=${SLOW_S}s`);
const req = enc(vlessRequest(9999, '192.168.50.30', Buffer.from('GET /10mb.bin HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n')));
ws.send(frame(1, 0x80, req));

// 阶段 A：正常消费 4s
let lastPrint = total;
for (let i = 0; i < 4 && !dead; i++) {
	await new Promise(r => setTimeout(r, 1000));
	console.log(`${T()} [fast] ${(total/1048576).toFixed(2)}MB (+${((total - lastPrint)/1048576).toFixed(2)}MB/s) credits=${creditsSent}`);
	lastPrint = total;
}

// 阶段 B：持续慢消费 SLOW_S 秒（socket.pause = 真 TCP 背压）
console.log(`${T()} === SLOW ${SLOW_S}s（socket.pause，制造持续背压）===`);
ws._socket.pause();
const sock = ws._socket;
sock.on('close', () => die('underlying socket closed (during pause)'));
const slowStart = total;
for (let i = 0; i < SLOW_S && !dead; i++) {
	await new Promise(r => setTimeout(r, 1000));
	console.log(`${T()} [SLOW ${i+1}/${SLOW_S}] frozen at ${(total/1048576).toFixed(2)}MB (bytes-in-kernel growing)`);
}
// 阶段 C：恢复
if (!dead) {
	console.log(`${T()} === RESUME ===`);
	ws._socket.resume();
	for (let i = 0; i < 8 && !dead; i++) {
		await new Promise(r => setTimeout(r, 1000));
		console.log(`${T()} [recovery] ${(total/1048576).toFixed(2)}MB (+${((total - lastPrint)/1048576).toFixed(2)}MB/s)`);
		lastPrint = total;
	}
}
if (!dead) console.log(`${T()} === SURVIVED: 连接未被打断 (${(total/1048576).toFixed(2)}MB, 慢消费期间封存 ${(total-slowStart)/1048576 | 0}B) ===`);
process.exit(dead ? 2 : 0);
