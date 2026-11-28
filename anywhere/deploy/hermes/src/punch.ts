// p2p 打洞信令（anywhere T3）：两台 anywhere 设备（leaf/hub）通过本 Worker
// 交换 UDP 打洞候选地址，键是共享的 punch token + 设备 id。客户端实现见
// anywhere/src/p2p/signal.rs（HermesSignal）。
//
// 运行位置：HermesAgentDispatcher DO 内 —— 注册表走 KV，KV 只在 DO 可用；
// 由 index.ts 的 DO fetch 在 `处理请求` 之前按路径前缀拦截进来。必须先于
// router.ts 的两个数据面分支（WS upgrade / POST 叉HTTP·gRPC 隧道），
// 否则 punch 的 POST 会被当成隧道流量吞掉。
//
// 端点（全部 JSON；punch/* 要求 `Authorization: Bearer <punch token>`）：
// - POST punch/register        注册本机候选集（幂等 upsert，重复注册刷新 TTL）。
// - GET  punch/peer/<device>   拉取同 token 下其它设备的最新注册（排除自身）。
// - GET  admin/punch/tokens    管理员 cookie 鉴权，列出合并（env+DO）token。
// - POST admin/punch/tokens    管理员 cookie 鉴权，{action:"add"|"remove", token}
//                              增删并持久化到 DO KV（env 里的引导 token 删不掉）。
//
// 存储复用 DO 的 kv 表（无新表）：
// - punch:reg:<token>:<device> = 注册 JSON + 服务器时间戳；读取时惰性删除过期行
//   （过期判定：存储时间戳 + ttl 与当前时间比较，过期 ⇒ 视为不存在并顺手 DELETE）。
// - punch:tokens               = JSON 数组，admin 追加的持久 token；
//   env.PUNCH_TOKENS（逗号分隔）只作引导，不回写。

import { MD5MD5 } from './utils';
import type { RuntimeEnv } from './types';

/** 默认注册有效期（秒）：客户端每轮打洞都会重注册，服务端兜底过期。 */
const 默认注册TTL秒 = 120;
/** 注册 TTL 上限（秒）：防止误传的 ttl_secs 把过期行变成残留。 */
const 最大注册TTL秒 = 3600;
/** 单条注册/查询的 device 长度上限。 */
const 最大device长度 = 128;
/** 注册表键前缀。 */
const 注册键前缀 = 'punch:reg:';
/** admin 持久 token 表键。 */
const 令牌表键 = 'punch:tokens';
/** 与 anywhere/src/p2p/signal.rs 的 RegisterBody 对齐的注册请求体。 */
interface 注册请求体 {
	device?: string;
	candidates?: Array<{ addr?: string; kind?: string }>;
	epoch?: number;
	ttl_secs?: number;
}

/** KV 里实际落盘的注册记录：请求体 + 服务器收包时间戳（毫秒）。 */
interface 注册记录 {
	device: string;
	candidates: Array<{ addr: string; kind: string }>;
	epoch: number;
	ttl_secs: number;
	ts: number;
}

function JSON响应(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			'Content-Type': 'application/json;charset=utf-8',
			'Cache-Control': 'no-store',
		},
	});
}

function 错误JSON(message: string, status: number): Response {
	return JSON响应({ ok: false, error: message }, status);
}

/** 从 Authorization 头解析 Bearer token（大小写不敏感的 scheme）。 */
function bearer令牌(request: Request): string | null {
	const 头 = (request.headers.get('Authorization') || '').trim();
	const 匹配 = /^Bearer[ \t]+(\S+)$/i.exec(头);
	return 匹配 ? 匹配[1] : null;
}

/** env 引导 token：PUNCH_TOKENS 逗号分隔。 */
function env令牌列表(env: RuntimeEnv): string[] {
	return (env.PUNCH_TOKENS || '')
		.split(',')
		.map((t) => t.trim())
		.filter((t) => t.length > 0);
}

/** 合并 env 引导 token 与 DO 持久 token（punch:tokens JSON 数组）。 */
async function 合并令牌集合(env: RuntimeEnv): Promise<Set<string>> {
	const 集合 = new Set<string>(env令牌列表(env));
	try {
		const 存储 = await env.KV.get(令牌表键);
		if (存储) {
			const 解析 = JSON.parse(存储) as unknown;
			if (Array.isArray(解析)) {
				for (const t of 解析) if (typeof t === 'string' && t.length > 0) 集合.add(t);
			}
		}
	} catch {
		// 令牌表损坏/读取失败：退回 env 引导 token，信令不至于整体锁死。
	}
	return 集合;
}

/** 校验 punch/* 端点的 Bearer token；通过返回 token 本身（作为存储键的一部分）。 */
async function 校验punch令牌(request: Request, env: RuntimeEnv): Promise<string | null> {
	const token = bearer令牌(request);
	if (!token) return null;
	const 集合 = await 合并令牌集合(env);
	return 集合.has(token) ? token : null;
}

/** 复用 router.ts 的管理员 cookie 鉴权：auth = MD5MD5(UA + KEY + ADMIN)。 */
async function 校验管理员cookie(request: Request, env: RuntimeEnv): Promise<boolean> {
	const 管理员密码 = env.ADMIN || env.admin || env.PASSWORD || env.password || env.pswd || env.TOKEN || env.KEY || env.UUID || env.uuid;
	if (!管理员密码) return false;
	const 加密秘钥 = env.KEY || '勿动此默认密钥，有需求请自行通过添加变量KEY进行修改';
	const UA = request.headers.get('User-Agent') || 'null';
	const cookies = request.headers.get('Cookie') || '';
	const authCookie = cookies.split(';').find((c) => c.trim().startsWith('auth='))?.split('=')[1];
	return authCookie === (await MD5MD5(UA + 加密秘钥 + 管理员密码));
}

/** env 来源的 token 在列表接口只回掩码（abcd...wxyz），绝不回完整值。 */
function 掩码令牌(token: string): string {
	if (token.length <= 4) return '*'.repeat(token.length);
	if (token.length <= 8) return token.slice(0, 2) + '...' + token.slice(-2);
	return token.slice(0, 4) + '...' + token.slice(-4);
}

function 注册键(token: string, device: string): string {
	// 同一 token 下键对 device 单射，注册表不会互相覆盖；跨 token 冲突需要
	// 先持有另一个 token，不在威胁模型内。
	return 注册键前缀 + token + ':' + device;
}

function 合法device(device: string): boolean {
	return device.length > 0 && device.length <= 最大device长度 && !/[\u0000-\u001f\u007f]/.test(device);
}

/** POST punch/register：幂等 upsert，重复注册刷新 TTL。 */
async function 处理注册(request: Request, env: RuntimeEnv, token: string): Promise<Response> {
	let body: 注册请求体;
	try {
		body = (await request.json()) as 注册请求体;
	} catch {
		return 错误JSON('请求体不是合法 JSON', 400);
	}
	const device = typeof body.device === 'string' ? body.device.trim() : '';
	if (!合法device(device)) return 错误JSON('device 缺失或非法', 400);
	if (!Array.isArray(body.candidates)) return 错误JSON('candidates 必须是数组', 400);
	const candidates = body.candidates
		.filter((c): c is { addr: string; kind: string } =>
			!!c && typeof c === 'object' && typeof c.addr === 'string' && typeof c.kind === 'string')
		.map((c) => ({ addr: c.addr, kind: c.kind }));
	const epoch = typeof body.epoch === 'number' && Number.isFinite(body.epoch) ? Math.floor(body.epoch) : 0;
	const ttl_secs = Math.min(
		Math.max(Math.floor(body.ttl_secs || 默认注册TTL秒), 1),
		最大注册TTL秒,
	);
	const 记录: 注册记录 = { device, candidates, epoch, ttl_secs, ts: Date.now() };
	try {
		await env.KV.put(注册键(token, device), JSON.stringify(记录));
	} catch (err) {
		const message = (err as { message?: string })?.message || String(err);
		return 错误JSON('注册存储失败: ' + message, 500);
	}
	return JSON响应({ ok: true, registered: true });
}

/** 惰性过期清理：删除失败不影响主流程（下次读取会再试）。 */
async function 惰性删除(env: RuntimeEnv, key: string): Promise<void> {
	try {
		await env.KV.delete(key);
	} catch { /* ignore */ }
}

/** GET punch/peer/<device>：同 token 下除 <device> 外的最新非过期注册。 */
async function 处理peer查询(request: Request, env: RuntimeEnv, token: string, 原始路径: string): Promise<Response> {
	void request;
	const device = (() => {
		try {
			return decodeURIComponent(原始路径.slice('punch/peer/'.length));
		} catch {
			return '';
		}
	})();
	if (!合法device(device)) return 错误JSON('device 缺失或非法', 400);
	let 行: Array<{ key: string; value: string }>;
	try {
		行 = await env.KV.list(注册键前缀 + token + ':');
	} catch (err) {
		const message = (err as { message?: string })?.message || String(err);
		return 错误JSON('注册表读取失败: ' + message, 500);
	}
	const 现在 = Date.now();
	const peers: Array<{ device: string; candidates: Array<{ addr: string; kind: string }>; epoch: number; age_secs: number }> = [];
	for (const 行项 of 行) {
		let 记录: 注册记录 | null = null;
		try {
			const 解析 = JSON.parse(行项.value) as 注册记录;
			if (
				解析 && typeof 解析 === 'object'
				&& typeof 解析.device === 'string'
				&& Array.isArray(解析.candidates)
				&& typeof 解析.epoch === 'number'
				&& typeof 解析.ts === 'number'
			) {
				记录 = 解析;
			}
		} catch {
			记录 = null;
		}
		if (!记录) {
			// 解析不了的残留行按过期处理：视为不存在并顺手清掉。
			await 惰性删除(env, 行项.key);
			continue;
		}
		const ttl毫秒 = (记录.ttl_secs > 0 ? 记录.ttl_secs : 默认注册TTL秒) * 1000;
		if (现在 - 记录.ts >= ttl毫秒) {
			// 过期 ⇒ 视为不存在，opportunistic DELETE。
			await 惰性删除(env, 行项.key);
			continue;
		}
		if (记录.device === device) continue; // 自己的注册不回给自己。
		peers.push({
			device: 记录.device,
			candidates: 记录.candidates,
			epoch: 记录.epoch,
			age_secs: Math.max(0, Math.floor((现在 - 记录.ts) / 1000)),
		});
	}
	return JSON响应({ peers });
}

/** 合并后的 token 列表条目：store 来源回完整值（admin 要复制去删），
 *  纯 env 来源只回掩码 —— env 值不能从接口泄露。 */
async function 合并令牌条目(env: RuntimeEnv): Promise<Array<{ token: string; source: string }>> {
	const env令牌 = env令牌列表(env);
	let 存储令牌: string[] = [];
	try {
		const 存储 = await env.KV.get(令牌表键);
		if (存储) {
			const 解析 = JSON.parse(存储) as unknown;
			if (Array.isArray(解析)) {
				存储令牌 = 解析.filter((t): t is string => typeof t === 'string' && t.length > 0);
			}
		}
	} catch { /* 表损坏按空表展示 */ }
	const seen = new Set<string>();
	const entries: Array<{ token: string; source: string }> = [];
	for (const t of 存储令牌) {
		if (seen.has(t)) continue;
		seen.add(t);
		entries.push({ token: t, source: env令牌.includes(t) ? 'env+store' : 'store' });
	}
	for (const t of env令牌) {
		if (seen.has(t)) continue;
		seen.add(t);
		entries.push({ token: 掩码令牌(t), source: 'env' });
	}
	return entries;
}

/** GET/POST admin/punch/tokens：管理员 cookie 鉴权（沿用 router.ts 的 302 兜底）。 */
async function 处理admin令牌(request: Request, env: RuntimeEnv): Promise<Response> {
	if (!(await 校验管理员cookie(request, env))) {
		return new Response('重定向中...', { status: 302, headers: { Location: '/login' } });
	}
	if (request.method === 'GET') {
		return JSON响应({ tokens: await 合并令牌条目(env) });
	}
	if (request.method !== 'POST') return 错误JSON('admin/punch/tokens 仅支持 GET/POST', 405);
	let body: { action?: string; token?: string };
	try {
		body = (await request.json()) as { action?: string; token?: string };
	} catch {
		return 错误JSON('请求体不是合法 JSON', 400);
	}
	if (body.action !== 'add' && body.action !== 'remove') {
		return 错误JSON('action 必须是 add 或 remove', 400);
	}
	const token = typeof body.token === 'string' ? body.token.trim() : '';
	if (!token || token.length > 256 || token.includes(':')) {
		// ':' 是注册表键的分隔符，add 进来的 token 一律不带。
		return 错误JSON('token 缺失或非法', 400);
	}
	let 存储令牌: string[] = [];
	try {
		const 存储 = await env.KV.get(令牌表键);
		if (存储) {
			const 解析 = JSON.parse(存储) as unknown;
			if (Array.isArray(解析)) {
				存储令牌 = 解析.filter((t): t is string => typeof t === 'string' && t.length > 0);
			}
		}
	} catch { /* 表损坏按空表处理，本次动作会重建 */ }
	if (body.action === 'add') {
		if (!存储令牌.includes(token)) 存储令牌.push(token);
	} else {
		存储令牌 = 存储令牌.filter((t) => t !== token);
	}
	try {
		await env.KV.put(令牌表键, JSON.stringify(存储令牌));
	} catch (err) {
		const message = (err as { message?: string })?.message || String(err);
		return 错误JSON('令牌表写入失败: ' + message, 500);
	}
	return JSON响应({ ok: true, action: body.action, tokens: await 合并令牌条目(env) });
}

/**
 * punch 信令入口：由 HermesAgentDispatcher.fetch 在 `处理请求` 之前调用。
 * `原始路径` 保留大小写（device id 大小写敏感），端点匹配统一转小写。
 */
export async function 处理punch请求(request: Request, env: RuntimeEnv): Promise<Response> {
	const 原始路径 = (() => {
		try {
			return new URL(request.url).pathname.slice(1);
		} catch {
			return '';
		}
	})();
	const 路径 = 原始路径.toLowerCase();
	if (路径 === 'punch/register' || 路径.startsWith('punch/peer/')) {
		const token = await 校验punch令牌(request, env);
		if (!token) {
			return bearer令牌(request)
				? 错误JSON('punch token 无效', 403)
				: 错误JSON('缺少 Authorization: Bearer <punch token>', 401);
		}
		if (路径 === 'punch/register') {
			if (request.method !== 'POST') return 错误JSON('punch/register 仅支持 POST', 405);
			return 处理注册(request, env, token);
		}
		if (request.method !== 'GET') return 错误JSON('punch/peer/<device> 仅支持 GET', 405);
		return 处理peer查询(request, env, token, 原始路径);
	}
	if (路径 === 'admin/punch/tokens') {
		return 处理admin令牌(request, env);
	}
	return 错误JSON('未知的 punch 信令路径', 404);
}
