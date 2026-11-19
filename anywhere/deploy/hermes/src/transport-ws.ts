// WebSocket 多路复用通道（自定义帧 + 流ID + AES-XOR 混淆）。
// 由 Worker 原生 WebSocket 的事件监听（message/close/error）驱动。

// 下行发送窗口（字节）：workerd 的 WebSocket 在发送缓冲满时会自动关闭连接
// （types 文档："If the data can't be sent ... the socket is closed
// automatically"），一个缓冲溢出就杀掉整条隧道上的所有流（2026-11-16 Foker：
// xvideos 缩略图僵尸泵积压 ~7MB → "peer closed mid-frame" → 两槽同秒 EOF，
// 站点卡死）。客户端按消费量发 sid=0 credit 帧，泵在窗口耗尽时等待排空，
// 缓冲永不越过窗口 —— 真正的端到端背压。
//
// 窗口深度必须显著低于 workerd 的实际关闭阈值——2026-11-19 实测（debug 客户端
// 排空慢）：1MB 窗口下缓冲越过阈值 → workerd 静默杀掉整条 ws → transport EOF
// 风暴（重连后 ~9s 再次 EOF，session 全部流陪葬），反推阈值在 ~200-300KB 量级。
// 192KB ≈ 阈值的 3/4，留足轮询粒度的过冲余量；credit 粒度（客户端 64KB）<
// 窗口，流水线不断流。视频单流 5-8Mbps 对应 ~1MB/s，窗口足够；并发下载的
// 聚合上限 = 窗口/credit往返延迟，5 slot 聚合仍有 ~10-15MB/s。
const 发送窗口字节 = 192 * 1024;
// 窗口等待的轮询间隔（ms）。5ms：压缩两次检查之间的过冲幅度。
const 窗口轮询毫秒 = 5;

import { log } from './state';
import { 帧首帧标记, 帧关闭标记, WS早期数据最大字节, WS早期数据最大头长度 } from './state';
import { 编码帧, 编码Varint, 解码Varint, 数据转Uint8Array, 拼接字节数据, isSpeedTestSite, closeSocketQuietly, xorKeystreamInPlace } from './utils';
import { 解析魏烈思请求, 解码WS早期数据 } from './protocol';
import { forwardataTCP, forwardataudp, 创建请求TCP连接器 } from './forward';
import type { RemoteConnWrapper, 中止状态 } from './forward';
import type { TCPSocket, TCPConnector } from './types';

interface StreamRecord {
	remoteConn: RemoteConnWrapper;
	关闭标记: boolean;
	// 下行泵中止状态：与本流 StreamWS 共享，CLOSE/关闭流 置位后 connectStreams 停推。
	中止: 中止状态;
	// 上行写入串行链：保证同一流的多个 ws 帧按到达顺序写入远端 socket。
	// WritableStream writer 是独占锁，并发 getWriter() 会抛错丢数据。
	上行写入链: Promise<void>;
}

/** `处理WS请求` 返回给 Worker 的交接信息。 */
export interface WSHandoff {
	response: Response;
	serverSock: WebSocket;
	session: WebSocketSession;
}

/** 单条 WebSocket 连接的全部状态，由 Worker 侧事件监听驱动。 */
export class WebSocketSession {
	readonly serverSock: WebSocket;
	readonly yourUUID: string;
	private readonly tcpConnector: TCPConnector;

	private 混淆密钥: Uint8Array;
	private 发送计数器 = 0n;
	private 接收计数器 = 0n;
	private readonly 空闲超时ms = 120_000;
	private 空闲定时器: ReturnType<typeof setTimeout> | null = null;
	private 流映射 = new Map<number, StreamRecord>();
	private 流待发队列 = new Map<number, Uint8Array[]>();
	// 发送串行链：保证 serverSock.send 调用顺序与 counter 分配顺序一致。
	// counter 在调用方同步分配后立即返回 promise，加密 (await digest) 与其他流
	// 并行计算；只有最后的 send 串行——这样慢加密不会阻塞快加密的发送。
	private 发送串行链: Promise<void> = Promise.resolve();
	// 诊断 + 流控：追踪发送字节累计、自上次宏任务让出以来的字节预算。
	private 累计发送字节 = 0;
	private 上次诊断字节 = 0;
	private 上次诊断时间 = Date.now();
	// 自上次 setTimeout 让出以来已 send 的字节数。超阈值强制让 CF I/O 泵。
	private 自上次让出字节 = 0;
	private readonly 让出阈值字节 = 64 * 1024;
	// 下行发送窗口（见文件头注释）：客户端 credit 帧到达后置位；未确认
	// 字节 = 已 send 的 DATA 字节 - 客户端已消费的 credit。旧客户端不发
	// credit → 信用模式 永不置位 → 泵不受门控（向后兼容）。
	private 信用模式 = false;
	private 未确认字节 = 0;

	constructor(
		serverSock: WebSocket, 混淆密钥: Uint8Array,
		yourUUID: string, tcpConnector: TCPConnector,
	) {
		this.serverSock = serverSock;
		this.混淆密钥 = 混淆密钥;
		this.yourUUID = yourUUID;
		this.tcpConnector = tcpConnector;
		this.重置空闲超时();
	}

	/** 处理来自客户端的 WebSocket 消息（由 Worker 的 message 事件监听调用）。 */
	handleMessage(message: string | ArrayBuffer): void {
		const data = 数据转Uint8Array(
			message as ArrayBuffer | ArrayBufferView | Uint8Array,
		);
		this.处理传入帧序列(data).catch(() => {});
	}

	/** 处理 WebSocket 关闭（由 Worker 的 close 事件监听调用）。 */
	handleClose(): void {
		for (const [, s] of this.流映射) {
			try { s.remoteConn.writer?.releaseLock(); } catch { /* ignore */ }
			s.remoteConn.writer = null;
			try { s.remoteConn.socket?.close(); } catch { /* ignore */ }
		}
		this.流映射.clear();
		this.流待发队列.clear();
		clearTimeout(this.空闲定时器 ?? null);
		this.空闲定时器 = null;
	}

	/** 处理 WebSocket 错误（由 Worker 的 error 事件监听调用）。 */
	handleError(): void {
		this.handleClose();
	}

	/** 处理 sec-websocket-protocol 早期数据（在 fetch() 返回前调用）。 */
	processEarlyData(earlyDataHeader: string): void {
		(async () => {
			try {
				const ec = 解码WS早期数据(
					earlyDataHeader, this.yourUUID,
					WS早期数据最大字节, WS早期数据最大头长度,
				);
				if (ec?.byteLength) {
					const data = 数据转Uint8Array(ec);
					let 流ID: number;
					let flags: number;
					let payload: Uint8Array;
					try {
						const r1 = 解码Varint(data, 0);
						流ID = r1.value;
						const sidLen = r1.bytesRead;
						flags = data[sidLen];
						payload = data.subarray(sidLen + 1);
					} catch {
						return;
					}
					if (流ID !== 0 && payload.byteLength > 0 &&
						!(flags & 帧关闭标记)) {
						payload = await this.解密有效载荷(flags, payload);
					}
					if (流ID !== 0 && flags & 帧首帧标记) {
						this.处理首帧(流ID, payload)
							.catch((err) => log(`[流#${流ID}] 错误: ${err}`));
					}
				}
			} catch { /* ignore */ }
		})();
	}

	private 重置空闲超时(): void {
		clearTimeout(this.空闲定时器 ?? null);
		this.空闲定时器 = setTimeout(() => {
			log('[空闲] 超时关闭');
			closeSocketQuietly(this.serverSock);
		}, this.空闲超时ms);
	}

	private 加密并发送(
		streamId: number, flags: number, raw: Uint8Array | null,
	): Promise<void> {
		const payload = raw || new Uint8Array(0);
		// counter 分配是同步的，立刻就绪——此时调用方的 counter 即为协议顺序。
		// 加密本身（await crypto.subtle.digest）可与其他流并行。
		// 只有最后的 serverSock.send 需要按 counter 顺序串行，所以串行链
		// await 的是"密文 ready"这个 promise，而不是整个加密过程。
		let framePromise: Promise<Uint8Array>;
		if (payload.byteLength > 0) {
			const counter = this.发送计数器++;
			framePromise = this.异步加密帧(counter, payload, streamId, flags);
		} else {
			framePromise = Promise.resolve(编码帧(streamId, flags, new Uint8Array(0)));
		}

		const 本次任务 = this.发送串行链.then(async () => {
			const frame = await framePromise;
			try {
				// await：workerd 的 send 在缓冲满时 reject（并自动关闭 socket）。
				// 不 await 的话拒绝被静默吞掉，帧丢失 + 失败不可见。
				await this.serverSock.send(frame);
				this.累计发送字节 += frame.byteLength;
				this.自上次让出字节 += frame.byteLength;
				// 发送窗口记账：DATA 帧（含响应头）占用的缓冲由客户端 credit
				// 归还。sid=0 与 CLOSE 不计（sid=0 是窗口协议自身/keepalive，
				// CLOSE 空载荷且通常意味着流已终结）。
				if (streamId !== 0 && !(flags & 帧关闭标记)) {
					this.未确认字节 += payload.byteLength;
				}
				// 周期性诊断：每 50MB 或 30s 一行（仅高流量场景偶现）。
				const now = Date.now();
				if (
					this.累计发送字节 - this.上次诊断字节 >= 50 * 1024 * 1024 ||
					now - this.上次诊断时间 >= 30_000
				) {
					const 周期字节 = this.累计发送字节 - this.上次诊断字节;
					const 周期毫秒 = now - this.上次诊断时间;
					if (周期字节 > 0) {
						const 速率MBps = (周期字节 / 1024 / 1024) / (周期毫秒 / 1000);
						log(`[WS发送] ${速率MBps.toFixed(2)}MB/s, 总计 ${(this.累计发送字节 / 1024 / 1024).toFixed(1)}MB`);
					}
					this.上次诊断字节 = this.累计发送字节;
					this.上次诊断时间 = now;
				}
				// 流控：累计 send 字节超过阈值时让出宏任务，让 CF runtime
				// 把 WS 内部 buffer 写到 TCP。microtask (await Promise.resolve)
				// 优先级太高，不给 I/O 泵机会。
				if (this.自上次让出字节 >= this.让出阈值字节) {
					this.自上次让出字节 = 0;
					await new Promise<void>(resolve => setTimeout(resolve, 0));
				}
			} catch (err) {
				log(`[WS发送] send 失败: ${(err as { message?: string })?.message ?? err}`);
			}
		});
		this.发送串行链 = 本次任务.catch(() => { /* ignore */ });
		return 本次任务;
	}

	// 加密直接在目标帧内完成：一次分配（帧），一次融合 XOR 写入，省掉
	// 密文中转缓冲 + 编码帧 的两次整帧拷贝。
	private async 异步加密帧(
		counter: bigint, payload: Uint8Array, streamId: number, flags: number,
	): Promise<Uint8Array> {
		const counterBytes = new Uint8Array(8);
		new DataView(counterBytes.buffer).setBigUint64(0, counter, true);
		const hash = new Uint8Array(
			await crypto.subtle.digest(
				'SHA-256',
				new Uint8Array([...this.混淆密钥, ...counterBytes]),
			),
		);
		const sid = 编码Varint(streamId);
		const len = 编码Varint(payload.byteLength);
		const frame = new Uint8Array(sid.length + 1 + len.length + payload.byteLength);
		frame.set(sid, 0);
		frame[sid.length] = flags;
		frame.set(len, sid.length + 1);
		frame.set(payload, sid.length + 1 + len.length);
		xorKeystreamInPlace(frame.subarray(sid.length + 1 + len.length), hash);
		return frame;
	}

	private 发送帧到客户端(
		streamId: number, flags: number, data: Uint8Array | null,
	): Promise<void> {
		if (this.serverSock.readyState !== WebSocket.OPEN) {
			return Promise.resolve();
		}
		return this.加密并发送(streamId, flags, data);
	}

	private 关闭流(streamId: number): void {
		log(`[流#${streamId}] 关闭流 called, exists=${this.流映射.has(streamId)}`);
		const s = this.流映射.get(streamId);
		if (s) {
			// CLOSE frame must respect the send order: enqueue on the
			// serial chain so it arrives AFTER any pending data frames.
			// Bypassing the chain would let CLOSE overtake data still being
			// encrypted, causing the client to see early stream termination
			// and drop subsequent (in-flight) bytes.
			const closeTask = this.发送串行链.then(() => {
				const frame = 编码帧(streamId, 帧关闭标记, new Uint8Array(0));
				try { this.serverSock.send(frame); } catch { /* ignore */ }
			});
			this.发送串行链 = closeTask.catch(() => { /* ignore */ });
			this.拆除流(streamId, s);
		}
		this.重置空闲超时();
	}

	/** 关闭流与客户端 CLOSE 共用的拆除动作：中止下行泵、关远端 socket、清映射。CLOSE 帧顺序由调用方保证。 */
	private 拆除流(streamId: number, s: StreamRecord): void {
		s.中止.已中止 = true;
		try { s.remoteConn.writer?.releaseLock(); } catch { /* ignore */ }
		s.remoteConn.writer = null;
		try { s.remoteConn.socket?.close(); } catch { /* ignore */ }
		this.流映射.delete(streamId);
		this.流待发队列.delete(streamId);
	}

	/** 下行发送窗口门（见文件头注释）：信用模式启用且未确认字节超过窗口时
	 * 挂起，直到客户端的 credit 把窗口排空。泵在每次读 origin 前调用，
	 * 因此缓冲深度被钳在窗口附近，永远不会触发 workerd 的自动关闭。 */
	private async 等待发送窗口(): Promise<void> {
		while (
			this.信用模式 && this.未确认字节 > 发送窗口字节 &&
			this.serverSock.readyState === WebSocket.OPEN
		) {
			await new Promise((resolve) => setTimeout(resolve, 窗口轮询毫秒));
		}
	}

	private 创建StreamWS(streamId: number, 中止: 中止状态) {
		const self = this;
		return {
			中止,
			get readyState(): number { return self.serverSock.readyState; },
			等待发送窗口: (): Promise<void> => self.等待发送窗口(),
			send: (
				data: Uint8Array | ArrayBuffer | ArrayBufferView,
			): Promise<void> => {
				// 中止后丢弃下行帧：不再向客户端已销毁的流推数据。
				if (中止.已中止) return Promise.resolve();
				return self.发送帧到客户端(
					streamId, 0, 数据转Uint8Array(data),
				);
			},
			close: (): void => { self.关闭流(streamId); },
		};
	}

	private 创建RemoteConn(streamId: number): RemoteConnWrapper {
		const self = this;
		let _socket: TCPSocket | null = null;
		const wrapper: RemoteConnWrapper = {
			connectingPromise: null,
			retryConnect: null,
			socketWritePromise: null as Promise<void> | null,
			writer: null as WritableStreamDefaultWriter | null,
			get socket() { return _socket; },
			set socket(value: TCPSocket | null) {
				_socket = value;
				// 换新 socket 时先释放旧 writer（旧锁属于旧 socket 的 writable）。
				if (wrapper.writer) {
					try { wrapper.writer.releaseLock(); } catch { /* ignore */ }
					wrapper.writer = null;
				}
				if (value) {
					// writer 获取一次、流生命周期内复用；并发 write 由
					// WritableStream 按调用顺序排队。
					let writer: WritableStreamDefaultWriter;
					try {
						writer = value.writable.getWriter();
					} catch {
						wrapper.writer = null;
						return;
					}
					wrapper.writer = writer;
					const pending = self.流待发队列.get(streamId);
					if (pending && pending.length > 0) {
						const arr = pending.splice(0);
						self.流待发队列.delete(streamId);
						wrapper.socketWritePromise = (async () => {
							try {
								for (const pkt of arr) {
									try { await writer.write(pkt); }
									catch { /* ignore */ }
								}
							} catch { /* ignore */ }
							finally { wrapper.socketWritePromise = null; }
						})();
					}
				}
			},
		};
		return wrapper;
	}

	private 解密有效载荷(
		flags: number, payload: Uint8Array,
	): Promise<Uint8Array> {
		if (!payload || payload.byteLength === 0 || flags & 帧关闭标记) {
			return Promise.resolve(payload);
		}
		// counter 分配是同步的，立刻就绪——调用顺序 = WS 消息到达顺序 = 协议顺序。
		// 加密用 sync counter + async digest，让多帧解密可以并行计算。
		const counter = this.接收计数器++;
		return this.异步解密(counter, payload);
	}

	private async 异步解密(
		counter: bigint, payload: Uint8Array,
	): Promise<Uint8Array> {
		const counterBytes = new Uint8Array(8);
		new DataView(counterBytes.buffer).setBigUint64(0, counter, true);
		const hash = new Uint8Array(
			await crypto.subtle.digest(
				'SHA-256',
				new Uint8Array([...this.混淆密钥, ...counterBytes]),
			),
		);
		// 原地解密：payload 是 WS 消息的子数组，密文此后无人使用，零分配。
		xorKeystreamInPlace(payload, hash);
		return payload;
	}

	private async 处理首帧(
		streamId: number, payload: Uint8Array,
	): Promise<void> {
		const 中止: 中止状态 = { 已中止: false };
		const 流WS = this.创建StreamWS(streamId, 中止);
		const 流remoteConn = this.创建RemoteConn(streamId);
		this.流映射.set(streamId, {
			remoteConn: 流remoteConn, 关闭标记: false, 中止,
			上行写入链: Promise.resolve(),
		});

		try {
			const 解析结果 = 解析魏烈思请求(payload, this.yourUUID);
			if (解析结果.hasError) {
				log(`[流#${streamId}] 魏烈思解析失败: ${解析结果.message}`);
				this.关闭流(streamId);
				return;
			}
			const { port, hostname, version, isUDP, rawClientData } = 解析结果;
			if (isSpeedTestSite(hostname)) {
				this.关闭流(streamId);
				return;
			}
			if (isUDP) {
				if (port !== 53) {
					this.关闭流(streamId);
					return;
				}
				log(`[流#${streamId}] UDP DNS -> 8.8.4.4:53`);
				let tcpDNS查询: Uint8Array = rawClientData;
				if (rawClientData.byteLength < 2 ||
					((rawClientData[0] << 8) | rawClientData[1]) !==
						rawClientData.byteLength - 2) {
					tcpDNS查询 = new Uint8Array(rawClientData.byteLength + 2);
					tcpDNS查询[0] = (rawClientData.byteLength >>> 8) & 0xff;
					tcpDNS查询[1] = rawClientData.byteLength & 0xff;
					tcpDNS查询.set(rawClientData, 2);
				}
				const dns响应上下文 = { 缓存: new Uint8Array(0) };
				await forwardataudp(
					tcpDNS查询, 流WS, null, null,
					(dnsRespChunk) => {
						const 当前响应块 = 数据转Uint8Array(dnsRespChunk);
						const 响应输入 = dns响应上下文.缓存.byteLength
							? 拼接字节数据(
								dns响应上下文.缓存, 当前响应块,
							)
							: 当前响应块;
						const 响应帧列表: Uint8Array[] = [];
						let responseCursor = 0;
						while (
							responseCursor + 2 <= 响应输入.byteLength
						) {
							const dnsLen = (
								响应输入[responseCursor] << 8
							) | 响应输入[responseCursor + 1];
							const dnsStart = responseCursor + 2;
							const dnsEnd = dnsStart + dnsLen;
							if (dnsEnd > 响应输入.byteLength) break;
							响应帧列表.push(
								响应输入.slice(dnsStart, dnsEnd),
							);
							responseCursor = dnsEnd;
						}
						dns响应上下文.缓存 = 响应输入.slice(responseCursor);
						return 响应帧列表.length
							? 响应帧列表
							: new Uint8Array(0);
					},
					this.tcpConnector,
				);
				this.关闭流(streamId);
				return;
			}
			const respHeader = new Uint8Array([version ?? 0, 0]);
			log(`[流#${streamId}] TCP ${hostname}:${port}`);
			// 提前应答（early answer）：在拨号上游之前先回 VLESS 响应头。
			// 此前响应头挂在源站第一包下行数据上（见 grain.ts 附加响应头），
			// 源站连不上/超时就永远没有头 —— 客户端只看到 CLOSE，把拨号记为
			// unanswered，浏览器挂到自身超时才报错，还累积客户端的
			// unanswered-dial 连击（误触发隧道退役）。先回头后拨号，失败时
			// 客户端看到"已应答 + 立即 CLOSE"，浏览器秒级收到重置并可重试。
			// 响应头经发送串行链发出，先于任何下行泵数据，顺序有保证；
			// 下游 connectStreams 的 headerData 传 null，不再重复附加。
			await 流WS.send(respHeader);
			await forwardataTCP(
				hostname, port, rawClientData, 流WS, null,
				流remoteConn, this.yourUUID, null, this.tcpConnector,
			);
			log(`[流#${streamId}] TCP 转发结束，关闭流`);
			this.关闭流(streamId);
		} catch (err) {
			log(
				`[流#${streamId}] 错误: ${
					(err as { message?: string })?.message || err
				}`,
			);
			this.关闭流(streamId);
		}
	}

	/** 循环解帧一条 WebSocket 消息。
	 *
	 * workerd 会把相邻的 send() 合并进一条 WebSocket 消息——客户端 io_loop
	 * 对下行早已做了同样的循环解帧（"循环解帧，严格边界"），服务端的上行入帧
	 * 却是单帧假设：合并消息里第一帧之后的所有帧被静默丢弃，且接收混淆计数器
	 * 不再前进，该 slot 后续所有帧解密成乱码。实测（2026-11-16 Foker）表现
	 * 为每条代理流精确停在源站 TLS 握手飞行包（~4.9KB）——浏览器的
	 * Finished+HTTP 请求上行永远到不了源站，间歇性复发（帧合并与否取决于
	 * 边缘时序）。逐帧解析直到消息耗尽；每帧同步调用处理单帧，保证解密计数
	 * 器按发送顺序分配。半帧（消息边界已损坏）丢弃剩余并记日志——不推进计数
	 * 器，与旧行为一致但留下诊断痕迹。 */
	private async 处理传入帧序列(data: Uint8Array): Promise<void> {
		let offset = 0;
		while (offset < data.byteLength) {
			let 流ID: number;
			let flags: number;
			let payload: Uint8Array;
			let consumed: number;
			try {
				const r1 = 解码Varint(data, offset);
				const sidLen = r1.bytesRead;
				flags = data[offset + sidLen];
				const r2 = 解码Varint(data, offset + sidLen + 1);
				const payloadLen = r2.value;
				const payloadStart = offset + sidLen + 1 + r2.bytesRead;
				if (payloadStart + payloadLen > data.byteLength) {
					log(
						`[传入帧] 消息尾 ${data.byteLength - offset}B 为不完整帧，丢弃剩余`,
					);
					return;
				}
				流ID = r1.value;
				payload = data.subarray(payloadStart, payloadStart + payloadLen);
				consumed = payloadStart + payloadLen;
			} catch {
				return;
			}
			this.处理单帧(流ID, flags, payload);
			offset = consumed;
		}
	}

	private 处理单帧(流ID: number, flags: number, payload: Uint8Array): void {
		this.重置空闲超时();
		if (流ID === 0) {
			// 下行 credit 帧：sid=0 载荷在两侧都不参与混淆计数器（客户端明文
			// 发送，这里不解密），4 字节 LE = 客户端自上次 credit 后消费的字节数。
			// 首个 credit 置位 信用模式 —— 旧客户端永不发送，泵保持不受门控。
			if (!(flags & 帧关闭标记) && payload.byteLength >= 4) {
				const credit = new DataView(
					payload.buffer, payload.byteOffset, 4,
				).getUint32(0, true);
				this.信用模式 = true;
				this.未确认字节 = Math.max(0, this.未确认字节 - credit);
			}
			return;
		}

		// 解密在这里启动（sync counter 分配，async digest），返回 promise。
		// 多帧解密可并行计算，但 counter 已按调用顺序锁定。
		const 明文Promise = payload.byteLength > 0 && !(flags & 帧关闭标记)
			? this.解密有效载荷(flags, payload)
			: Promise.resolve(payload);

		if (flags & 帧关闭标记) {
			const s = this.流映射.get(流ID);
			if (s) {
				this.拆除流(流ID, s);
				// 回显仅在真正拆除时发送。原来的无条件回显会与本流的
				// 关闭流()（下行泵结束时）产生重复 CLOSE：泵先结束 → 关闭流
				// 发一条；客户端 CLOSE 随后到达 → 流已不在映射 → 再无条件
				// 回显一条。客户端的 self-closed 队列只能匹配一条，多余的
				// 一条被计成协议失步（2026-11-09 客户端日志："echo ignored"
				// 后紧跟 "rejected"，同一流 ID）。旧注释里"区分尾巴"的诊断
				// 信号由客户端分支日志承担，不依赖这条回显。
				// 空载荷不占混淆计数器，排在串行链上也在该流已入队的数据之后。
				this.发送帧到客户端(流ID, 帧关闭标记, null);
			}
			this.重置空闲超时();
			return;
		}

		if (flags & 帧首帧标记) {
			// 首帧需要解密后才能解析协议，正常 await。首帧之间不存在串行约束。
			明文Promise
				.then((plain) => this.处理首帧(流ID, plain))
				.catch((err) => log(`[流#${流ID}] 错误: ${err}`));
			return;
		}

		const s = this.流映射.get(流ID);
		if (!s || s.关闭标记) return;
		// 同步在流写入链上预占位：保证上行写入按 ws 到达顺序，即使解密乱序完成。
		const 等待pending = s.remoteConn.socketWritePromise
			? s.remoteConn.socketWritePromise.catch(() => { /* ignore */ })
			: Promise.resolve();
		const 本次写入 = Promise.all([s.上行写入链, 等待pending]).then(async () => {
			if (s.关闭标记) return;
			const plain = await 明文Promise;
			const writer = s.remoteConn.writer;
			if (!writer || plain.byteLength === 0) {
				if (plain.byteLength > 0) {
					log(`[流#${流ID}] 上行排队 ${plain.byteLength}B (socket未就绪)`);
					let queue = this.流待发队列.get(流ID);
					if (!queue) {
						queue = [];
						this.流待发队列.set(流ID, queue);
					}
					queue.push(plain);
				}
				return;
			}
			// 共享 writer（流创建时获取一次）：WritableStream 按调用顺序排队，
			// 不再每帧 getWriter/releaseLock。
			try { await writer.write(plain); }
			catch (err) {
				log(
					`[流#${流ID}] 上行写入失败: ${
						(err as { message?: string })?.message ?? err
					}`,
				);
			}
		});
		s.上行写入链 = 本次写入.catch(() => { /* ignore */ });
	}
}

export async function 处理WS请求(
	request: Request, yourUUID: string, _url: URL,
): Promise<WSHandoff> {
	void _url;
	const WS套接字对 = new WebSocketPair();
	const [clientSock, serverSockRaw] = Object.values(WS套接字对);
	const serverSock = serverSockRaw as WebSocket;
	serverSock.binaryType = 'arraybuffer';

	const 混淆密钥 = new Uint8Array(
		await crypto.subtle.digest(
			'SHA-256',
			new TextEncoder().encode(yourUUID + 'anywhere-obfuscation-v1'),
		),
	);
	// 在 fetch() 期间捕获 TCP connector，之后事件回调里 request.fetcher 不可用。
	const tcpConnector = 创建请求TCP连接器(request);
	const session = new WebSocketSession(
		serverSock, 混淆密钥, yourUUID, tcpConnector,
	);

	const earlyDataHeader =
		request.headers.get('sec-websocket-protocol') || '';
	if (earlyDataHeader) {
		session.processEarlyData(earlyDataHeader);
	}

	return {
		response: new Response(
			null,
			{
				status: 101, webSocket: clientSock,
				headers: { 'Sec-WebSocket-Extensions': '' },
			} as ResponseInit & { webSocket: WebSocket },
		),
		serverSock,
		session,
	};
}
