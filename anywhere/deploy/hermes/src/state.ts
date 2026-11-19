// 全局可变状态（原 _worker.js 顶部 let 变量）。
// 模块单例：每个 isolate 内共享一份，跟 Pages 项目语义保持一致。

import type { ParsedProxyAddress } from './types';
import { TOKENS } from './tokens';

export interface ConfigJSON {
	[key: string]: unknown;
}

export const state = {
	config_JSON: null as ConfigJSON | null,
	反代IP: '' as string,
	启用SOCKS5反代: null as null | 'socks5' | 'http' | 'https' | 'turn' | 'sstp',
	启用SOCKS5全局反代: false as boolean,
	我的SOCKS5账号: '' as string,
	parsedSocks5Address: {} as ParsedProxyAddress | Record<string, never>,
	缓存SOCKS5白名单: null as string[] | null,
	缓存反代IP: undefined as string | undefined,
	缓存反代解析数组: undefined as Array<[string, number]> | undefined,
	缓存反代数组索引: 0 as number,
	// PROXYIP 失败黑名单：{ "ip:port": 失效截止时间戳 }。
	// 由 connectStreams 检测 TLS handshake_failure / 极短响应触发拉黑。
	反代失败黑名单: new Map<string, number>(),
	启用反代兜底: true as boolean,
	调试日志打印: false as boolean,
	SOCKS5白名单: [
		'*tapecontent.net',
		'*cloudatacdn.com',
		'*loadshare.org',
		'*cdn-centaurus.com',
		'scholar.google.com',
	] as string[],
	TCP并发拨号数: 2 as number,
	反代并发拨号数: 1 as number,
	预加载竞速拨号: false as boolean,
};

export const Version = '2026-09-22 20:01:17';

export const 帧首帧标记 = 0x80;
export const 帧关闭标记 = 0x40;
export const 帧数据标记 = 0x00;

export const Pages静态页面 = 'https://edt-pages.github.io';
// 默认反代 IP 域名特征码（与上游 openclaw 一致，避免字面量直出）。
export const 特征码字典 = [
	(Proxy.name + 'IP').toUpperCase(),
	'cmliu',
	'090227',
];

// 汇聚订阅统一 UA（与上游 2026-09-22 一致）。上游名走 TOKENS：这里的相邻字面量拼接
// 会被 esbuild 折叠，手工拆 'edge' + 'tunnel' 在产物里仍是明文。
export const 汇聚订阅_UA =
	'v2rayN/' + TOKENS.上游标识 + ' (https://github.com/' + 特征码字典[1] + '/' + TOKENS.上游标识 + ')';

export const WS早期数据最大字节 = 8 * 1024;
export const WS早期数据最大头长度 = Math.ceil((WS早期数据最大字节 * 4) / 3) + 4;

export const 上行合包目标字节 = 20 * 1024;
export const 上行队列最大字节 = 16 * 1024 * 1024;
export const 上行队列最大条目 = 4096;

// Downlink grain packet size. 64KB halves the per-frame constant costs
// (one SHA-256 per frame, promise/send-chain machinery, ws message count)
// on downlink-heavy load. The XOR (异步加密帧) is linear in bytes but now
// word-wise (utils.xorKeystreamInPlace, 7.3x over the old byte loop), so
// the CPU-limit events thin out substantially instead of only marginally.
// Client side is size-agnostic: decode_frame is length-driven (varint +
// zero-copy slice, no cap) and the io_loop read buffer is 256KB, so old
// clients parse 64KB frames unchanged. Keep < 256KB.
/// 32KB（勿加回 64KB）：ws 消息越大，发给慢消费者时的 flush 时间越长，
/// workerd 的自动关闭（"data can't be sent → socket closed"）越容易在消息刷到一半时触发，
/// 客户端表现为 "ws: peer closed mid-frame" → transport EOF 风暴（2026-11-19 实测：
/// 64KB 帧 + debug 客户端 = 分钟级必死；32KB + 192KB 窗口 = 存活）。CPU 开销可接受：
/// word-wise XOR（7.3x）下每帧常数成本减半即可。
export const 下行Grain包字节 = 32 * 1024;
export const 下行Grain尾部阈值 = 512;
export const 下行Grain静默毫秒 = 0;

export function log(...args: unknown[]): void {
	if (state.调试日志打印) console.log(...args);
}
