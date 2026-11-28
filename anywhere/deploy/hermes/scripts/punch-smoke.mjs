#!/usr/bin/env node
// p2p 打洞信令冒烟（对应 src/punch.ts）：对本地 wrangler dev 跑完整的
// register → peer → 过期 → admin token 管理 序列。
//
// 用法（两个终端）：
//   npx wrangler dev --local-protocol http --port 8788    # 终端 A（读 .dev.vars）
//   node scripts/punch-smoke.mjs http://127.0.0.1:8788    # 终端 B
//
// 等价 curl 序列（token 取 .dev.vars 里 PUNCH_TOKENS 的第一个）：
//   T=dev-punch-bootstrap-0123456789abcdef
//   curl -s -X POST http://127.0.0.1:8788/punch/register \
//     -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
//     -d '{"device":"phone","candidates":[{"addr":"192.168.1.20:4242","kind":"v4_lan"},{"addr":"[240e:1::2]:4242","kind":"v6_direct"}],"epoch":1}'
//   curl -s -X POST http://127.0.0.1:8788/punch/register \
//     -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
//     -d '{"device":"home","candidates":[{"addr":"10.0.0.2:4242","kind":"v4_lan"}],"epoch":5}'
//   curl -s http://127.0.0.1:8788/punch/peer/phone  -H "Authorization: Bearer $T"   # 看到 home
//   curl -s http://127.0.0.1:8788/punch/peer/home   -H "Authorization: Bearer $T"   # 看到 phone
//   # 过期行为：ttl_secs:1 的注册，睡 2s 后再查应消失（惰性删除）
//   curl -s -X POST .../punch/register -d '{"device":"ghost","candidates":[],"epoch":9,"ttl_secs":1}'
//   sleep 2 && curl -s .../punch/peer/phone -H "Authorization: Bearer $T"           # peers 里无 ghost

import { createHash } from 'node:crypto';

const BASE = process.argv[2] || 'http://127.0.0.1:8788';
const UA = 'punch-smoke';
const BOOTSTRAP_TOKEN = process.env.SMOKE_PUNCH_TOKEN || 'dev-punch-bootstrap-0123456789abcdef';
// 与 .dev.vars 一致；KEY 未设置时走 router.ts 的默认密钥。
const ADMIN_PASSWORD = process.env.SMOKE_ADMIN_PASSWORD || 'testadmin';
const DEFAULT_KEY = '勿动此默认密钥，有需求请自行通过添加变量KEY进行修改';

const md5hex = (s) => createHash('md5').update(s).digest('hex').toLowerCase();
// 与 utils.ts 的 MD5MD5 一致：md5(md5(s).slice(7, 27))。
const md5md5 = (s) => md5hex(md5hex(s).slice(7, 27));
const ADMIN_COOKIE = `auth=${md5md5(UA + DEFAULT_KEY + ADMIN_PASSWORD)}`;

let passed = 0;
let failed = 0;
function check(name, cond, extra = '') {
	if (cond) {
		passed++;
		console.log(`  ok  ${name}`);
	} else {
		failed++;
		console.log(`FAIL  ${name}${extra ? ` :: ${extra}` : ''}`);
	}
}

async function req(method, path, { token, body, cookie } = {}) {
	const headers = { 'User-Agent': UA };
	if (token) headers['Authorization'] = `Bearer ${token}`;
	if (cookie) headers['Cookie'] = cookie;
	if (body !== undefined) headers['Content-Type'] = 'application/json';
	const res = await fetch(BASE + path, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body),
		redirect: 'manual',
	});
	const text = await res.text();
	let json = null;
	try { json = JSON.parse(text); } catch { /* 非 JSON 响应（如 302 页面） */ }
	return { status: res.status, json, text, location: res.headers.get('location') };
}

const register = (body, token = BOOTSTRAP_TOKEN) => req('POST', '/punch/register', { token, body });
const peer = (device, token = BOOTSTRAP_TOKEN) => req('GET', `/punch/peer/${device}`, { token });

console.log(`punch smoke against ${BASE}`);

// ---- 1) 基本注册（幂等 upsert）----
{
	const res = await register({
		device: 'phone',
		candidates: [
			{ addr: '192.168.1.20:4242', kind: 'v4_lan' },
			{ addr: '[240e:1::2]:4242', kind: 'v6_direct' },
		],
		epoch: 1,
	});
	check('register phone -> {"ok":true,"registered":true}', res.status === 200 && res.json?.ok === true && res.json?.registered === true, `status=${res.status} body=${res.text}`);
}
{
	const res = await register({
		device: 'home',
		candidates: [{ addr: '10.0.0.2:4242', kind: 'v4_lan' }],
		epoch: 5,
	});
	check('register home -> ok', res.status === 200 && res.json?.registered === true, `status=${res.status} body=${res.text}`);
}

// ---- 2) peer 查询：互相可见、排除自己、字段完整 ----
{
	const res = await peer('phone');
	const peers = res.json?.peers ?? [];
	const home = peers.find((p) => p.device === 'home');
	check('peer/phone sees home', res.status === 200 && !!home, `status=${res.status} body=${res.text}`);
	check('home peers entry has candidates+epoch+age_secs', !!home
		&& Array.isArray(home.candidates)
		&& home.candidates[0]?.addr === '10.0.0.2:4242'
		&& home.candidates[0]?.kind === 'v4_lan'
		&& home.epoch === 5
		&& typeof home.age_secs === 'number' && home.age_secs >= 0, JSON.stringify(peers));
	check('peer/phone excludes itself', !peers.some((p) => p.device === 'phone'), JSON.stringify(peers));
}
{
	const res = await peer('home');
	const seen = (res.json?.peers ?? []).map((p) => p.device).sort();
	check('peer/home sees exactly [phone]', res.status === 200 && seen.join(',') === 'phone', `status=${res.status} body=${res.text}`);
}

// ---- 3) 重复注册刷新内容（幂等 upsert）----
{
	await register({ device: 'phone', candidates: [{ addr: '192.168.1.20:5555', kind: 'v4_lan' }], epoch: 2 });
	const res = await peer('home');
	const phone = (res.json?.peers ?? []).find((p) => p.device === 'phone');
	check('re-register phone refreshes epoch+candidates', !!phone && phone.epoch === 2 && phone.candidates[0]?.addr === '192.168.1.20:5555', JSON.stringify(phone));
}

// ---- 4) 鉴权：缺 token 401、错 token 403、坏 body 400 ----
{
	const noToken = await req('POST', '/punch/register', { body: { device: 'x', candidates: [], epoch: 0 } });
	check('register without token -> 401', noToken.status === 401, `status=${noToken.status}`);
	const badToken = await peer('phone', 'not-a-valid-token');
	check('peer with wrong token -> 403', badToken.status === 403, `status=${badToken.status}`);
	const badBody = await req('POST', '/punch/register', { token: BOOTSTRAP_TOKEN, body: 'not-json' });
	check('register with non-JSON body -> 400', badBody.status === 400, `status=${badBody.status}`);
	const unknown = await peer('phone').then(() => req('GET', '/punch/unknown', { token: BOOTSTRAP_TOKEN }));
	check('unknown punch path -> 404', unknown.status === 404, `status=${unknown.status}`);
}

// ---- 5) 过期：ttl_secs=1 的注册睡 2s 后消失（惰性删除）----
{
	await register({ device: 'ghost', candidates: [], epoch: 9, ttl_secs: 1 });
	const before = await peer('phone');
	check('ghost visible before ttl', (before.json?.peers ?? []).some((p) => p.device === 'ghost'), before.text);
	await new Promise((r) => setTimeout(r, 2100));
	const after = await peer('phone');
	check('ghost gone after ttl expiry', !(after.json?.peers ?? []).some((p) => p.device === 'ghost'), after.text);
	const revived = await register({ device: 'ghost', candidates: [{ addr: '203.0.113.9:1111', kind: 'v4_reflexive' }], epoch: 10 });
	check('re-register after expiry works (fresh row)', revived.status === 200, `status=${revived.status}`);
}

// ---- 6) admin token 管理（cookie 鉴权沿用 /admin 模式）----
{
	const noAuth = await req('GET', '/admin/punch/tokens');
	check('admin tokens without cookie -> 302 /login', noAuth.status === 302 && noAuth.location === '/login', `status=${noAuth.status} location=${noAuth.location}`);
	const listed = await req('GET', '/admin/punch/tokens', { cookie: ADMIN_COOKIE });
	const tokens = listed.json?.tokens ?? [];
	check('admin tokens with cookie -> 200 list', listed.status === 200 && Array.isArray(tokens), `status=${listed.status} body=${listed.text}`);
	check('bootstrap env token listed masked only', tokens.some((t) => t.source === 'env' && t.token.length < BOOTSTRAP_TOKEN.length && !t.token.includes(BOOTSTRAP_TOKEN.slice(8, -4))), JSON.stringify(tokens));
}
const ADDED = 'smoke-added-token-abcdefabcdef';
{
	const add = await req('POST', '/admin/punch/tokens', { cookie: ADMIN_COOKIE, body: { action: 'add', token: ADDED } });
	check('admin add token -> ok', add.status === 200 && add.json?.ok === true, `status=${add.status} body=${add.text}`);
	const reg = await register({ device: 'admin-test', candidates: [], epoch: 3 }, ADDED);
	check('added token authenticates punch/register', reg.status === 200 && reg.json?.registered === true, `status=${reg.status}`);
	const remove = await req('POST', '/admin/punch/tokens', { cookie: ADMIN_COOKIE, body: { action: 'remove', token: ADDED } });
	check('admin remove token -> ok', remove.status === 200 && remove.json?.ok === true, `status=${remove.status}`);
	const revoked = await register({ device: 'admin-test', candidates: [], epoch: 4 }, ADDED);
	check('removed token rejected -> 403', revoked.status === 403, `status=${revoked.status}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
