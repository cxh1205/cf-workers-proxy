import type { ProxyConfig } from './config';

export const 会话Cookie名 = '__proxy_auth';
export const 携带密码的请求头 = 'X-Proxy-Auth';
export const 登录路径 = '/__proxy/login';
export const 会话有效期秒 = 30 * 24 * 60 * 60;
const 登录失败窗口毫秒 = 10 * 60 * 1000;
const 登录失败上限 = 10;
const 失败记录条数上限 = 10000;

const 编码器 = new TextEncoder();

function 转Base64Url(字节: Uint8Array): string {
	let 二进制 = '';
	for (let i = 0; i < 字节.length; i++) 二进制 += String.fromCharCode(字节[i]);
	return btoa(二进制).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function 解码Base64Url(文本: string): Uint8Array | null {
	try {
		const 补全 = 文本.replace(/-/g, '+').replace(/_/g, '/');
		const 二进制 = atob(补全);
		const 字节 = new Uint8Array(二进制.length);
		for (let i = 0; i < 二进制.length; i++) 字节[i] = 二进制.charCodeAt(i);
		return 字节;
	} catch {
		return null;
	}
}

async function SHA256(文本: string): Promise<Uint8Array> {
	const 摘要 = await crypto.subtle.digest('SHA-256', 编码器.encode(文本));
	return new Uint8Array(摘要);
}

/** 两个字符串各自取 SHA-256 摘要后逐字节异或比较，比较耗时不随内容变化 */
export async function 密码相等(候选: string, 真实: string): Promise<boolean> {
	const [甲, 乙] = await Promise.all([SHA256(候选), SHA256(真实)]);
	let 差异 = 0;
	for (let i = 0; i < 甲.length; i++) 差异 |= 甲[i] ^ 乙[i];
	return 差异 === 0;
}

const 密钥缓存 = new Map<string, Promise<CryptoKey>>();

function 获取签名密钥(密码: string): Promise<CryptoKey> {
	let 缓存 = 密钥缓存.get(密码);
	if (!缓存) {
		缓存 = SHA256(`cf-workers-proxy 会话签名:${密码}`).then((密钥字节) =>
			crypto.subtle.importKey('raw', 密钥字节, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
		);
		密钥缓存.set(密码, 缓存);
	}
	return 缓存;
}

/** 返回 <过期时间戳>.<签名> 形式的令牌 */
export async function 签发会话令牌(密码: string): Promise<string> {
	const 过期时间 = Math.floor(Date.now() / 1000) + 会话有效期秒;
	const 待签名 = `v1.${过期时间}`;
	const 密钥 = await 获取签名密钥(密码);
	const 签名 = new Uint8Array(await crypto.subtle.sign('HMAC', 密钥, 编码器.encode(待签名)));
	return `${过期时间}.${转Base64Url(签名)}`;
}

export async function 校验会话令牌(令牌: string, 密码: string): Promise<boolean> {
	const 分隔点 = 令牌.indexOf('.');
	if (分隔点 <= 0) return false;
	const 过期部分 = 令牌.slice(0, 分隔点);
	const 签名部分 = 令牌.slice(分隔点 + 1);
	if (!/^\d+$/.test(过期部分)) return false;
	const 给定签名 = 解码Base64Url(签名部分);
	if (!给定签名) return false;
	const 过期时间 = Number(过期部分);
	if (!Number.isFinite(过期时间) || 过期时间 <= Math.floor(Date.now() / 1000)) return false;
	const 密钥 = await 获取签名密钥(密码);
	const 期望签名 = new Uint8Array(await crypto.subtle.sign('HMAC', 密钥, 编码器.encode(`v1.${过期时间}`)));
	if (期望签名.length !== 给定签名.length) return false;
	let 差异 = 0;
	for (let i = 0; i < 期望签名.length; i++) 差异 |= 期望签名[i] ^ 给定签名[i];
	return 差异 === 0;
}

/** 解析 Cookie 头，返回 Map，同名 Cookie 以第一个为准 */
export function 解析Cookie(来源: Request | Headers | string): Map<string, string> {
	let 头 = '';
	if (typeof 来源 === 'string') 头 = 来源;
	else if (来源 instanceof Headers) 头 = 来源.get('cookie') ?? '';
	else 头 = 来源.headers.get('cookie') ?? '';
	const 映射 = new Map<string, string>();
	for (const 段 of 头.split(';')) {
		const 内容 = 段.trim();
		if (!内容) continue;
		const 等号 = 内容.indexOf('=');
		if (等号 === -1) continue;
		const 名 = 内容.slice(0, 等号).trim();
		const 值 = 内容.slice(等号 + 1).trim();
		if (!名 || 映射.has(名)) continue;
		映射.set(名, 值);
	}
	return 映射;
}

/** 去掉会话 Cookie，其余 Cookie 用 "; " 连接后返回 */
export function 移除会话Cookie(Cookie头: string): string {
	const 保留: string[] = [];
	for (const 段 of Cookie头.split(';')) {
		const 内容 = 段.trim();
		if (!内容) continue;
		const 等号 = 内容.indexOf('=');
		const 名 = (等号 === -1 ? 内容 : 内容.slice(0, 等号)).trim();
		if (名 === 会话Cookie名) continue;
		保留.push(内容);
	}
	return 保留.join('; ');
}

/** 从 Authorization: Basic ... 中取出密码字段 */
export function 提取Basic密码(authorization: string | null | undefined): string | null {
	if (!authorization) return null;
	const 匹配 = /^\s*basic\s+(\S+)\s*$/i.exec(authorization);
	if (!匹配) return null;
	try {
		const 二进制 = atob(匹配[1]);
		const 字节 = new Uint8Array(二进制.length);
		for (let i = 0; i < 二进制.length; i++) 字节[i] = 二进制.charCodeAt(i);
		const 解码 = new TextDecoder('utf-8').decode(字节);
		const 冒号 = 解码.indexOf(':');
		if (冒号 === -1) return null;
		return 解码.slice(冒号 + 1);
	} catch {
		return null;
	}
}

const 登录失败记录 = new Map<string, number[]>();

function 客户端标识(请求: Request): string {
	const 候选 = [
		请求.headers.get('cf-connecting-ip'),
		请求.headers.get('x-real-ip'),
		请求.headers.get('x-forwarded-for'),
	];
	for (const 值 of 候选) {
		if (值 && 值.trim() !== '') {
			const 第一个 = 值.split(',')[0].trim();
			if (第一个) return 第一个;
		}
	}
	return 'unknown';
}

function 清理失败记录(现在: number): void {
	for (const [键, 记录] of 登录失败记录) {
		const 保留 = 记录.filter((时刻) => 现在 - 时刻 < 登录失败窗口毫秒);
		if (保留.length === 0) 登录失败记录.delete(键);
		else if (保留.length !== 记录.length) 登录失败记录.set(键, 保留);
	}
}

/** 判断该客户端是否已被限制 */
export function 是否超出登录限制(请求: Request): boolean {
	const 现在 = Date.now();
	清理失败记录(现在);
	const 记录 = 登录失败记录.get(客户端标识(请求));
	if (!记录) return false;
	return 记录.filter((时刻) => 现在 - 时刻 < 登录失败窗口毫秒).length >= 登录失败上限;
}

/** 记录一次失败，同时清理过期的记录 */
export function 记录登录失败(请求: Request): void {
	const 现在 = Date.now();
	清理失败记录(现在);
	const 键 = 客户端标识(请求);
	const 记录 = 登录失败记录.get(键);
	if (记录) {
		记录.push(现在);
		return;
	}
	if (登录失败记录.size >= 失败记录条数上限) return;
	登录失败记录.set(键, [现在]);
}

export function 转义HTML(文本: string): string {
	return 文本
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

function 校验跳转目标(目标: string | null | undefined): string {
	if (typeof 目标 !== 'string' || 目标 === '') return '/';
	if (!目标.startsWith('/')) return '/';
	if (目标.startsWith('//') || 目标.startsWith('/\\')) return '/';
	if (/[\u0000-\u001f\u007f]/.test(目标)) return '/';
	return 目标;
}

/** 返回登录页的 HTML 响应 */
export function 生成登录页(跳转目标: string, 错误信息 = '', 状态码 = 200): Response {
	const 安全目标 = 校验跳转目标(跳转目标);
	const 安全错误 = 错误信息 ? `<div class="error">${转义HTML(错误信息)}</div>` : '';
	const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="icon" href="data:,">
<title>访问验证</title>
<style>
:root {
	--primary-color: #0969da;
	--bg-color: #f6f8fa;
	--card-bg: #ffffff;
	--text-color: #24292f;
	--border-color: #d0d7de;
}
@media (prefers-color-scheme: dark) {
	:root {
		--primary-color: #2f81f7;
		--bg-color: #0d1117;
		--card-bg: #161b22;
		--text-color: #c9d1d9;
		--border-color: #30363d;
	}
}
body {
	font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
	background-color: var(--bg-color);
	color: var(--text-color);
	display: flex;
	align-items: center;
	justify-content: center;
	height: 100vh;
	margin: 0;
}
.login-card {
	background: var(--card-bg);
	padding: 2rem;
	border-radius: 6px;
	box-shadow: 0 3px 6px rgba(140, 149, 159, 0.15);
	border: 1px solid var(--border-color);
	width: 100%;
	max-width: 340px;
	text-align: center;
}
.logo {
	margin-bottom: 1.5rem;
	font-size: 24px;
	font-weight: 600;
}
input[type="password"] {
	width: 100%;
	padding: 8px 12px;
	margin-bottom: 1rem;
	border: 1px solid var(--border-color);
	border-radius: 6px;
	background: var(--bg-color);
	color: var(--text-color);
	font-size: 14px;
	box-sizing: border-box;
	outline: none;
}
input[type="password"]:focus {
	border-color: var(--primary-color);
	box-shadow: 0 0 0 3px rgba(9, 105, 218, 0.3);
}
button {
	width: 100%;
	background-color: var(--primary-color);
	color: white;
	border: none;
	padding: 8px 16px;
	border-radius: 6px;
	font-size: 14px;
	font-weight: 500;
	cursor: pointer;
	transition: background-color 0.2s;
}
button:hover {
	opacity: 0.9;
}
.error {
	color: #cf222e;
	font-size: 13px;
	margin-bottom: 1rem;
	text-align: left;
}
</style>
</head>
<body>
	<div class="login-card">
		<div class="logo">受限资源</div>
		<form method="POST" action="/__proxy/login">
			${安全错误}
			<input type="hidden" name="next" value="${转义HTML(安全目标)}">
			<input type="password" name="password" placeholder="请输入访问密码" required autofocus>
			<button type="submit">登 录</button>
		</form>
	</div>
</body>
</html>`;
	return new Response(html, {
		status: 状态码,
		headers: {
			'Content-Type': 'text/html; charset=utf-8',
			'Cache-Control': 'no-store',
		},
	});
}

/** 处理登录页的 GET 和 POST */
export async function 处理登录请求(请求: Request, url: URL, 密码: string): Promise<Response> {
	const 是否HTTPS = url.protocol === 'https:';
	if (请求.method !== 'POST') {
		const 跳转目标 = 校验跳转目标(url.searchParams.get('next'));
		return 生成登录页(跳转目标);
	}
	if (是否超出登录限制(请求)) {
		return 生成登录页('/', '尝试次数过多，请稍后再试', 429);
	}
	let 表单: FormData | null = null;
	try {
		表单 = await 请求.formData();
	} catch {
		表单 = null;
	}
	const 密码字段 = 表单?.get('password');
	const 下一跳字段 = 表单?.get('next');
	const 跳转目标 = 校验跳转目标(typeof 下一跳字段 === 'string' ? 下一跳字段 : '/');
	if (typeof 密码字段 === 'string' && (await 密码相等(密码字段, 密码))) {
		const 令牌 = await 签发会话令牌(密码);
		const Cookie = `${会话Cookie名}=${令牌}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${会话有效期秒}${是否HTTPS ? '; Secure' : ''}`;
		return new Response(null, {
			status: 302,
			headers: {
				Location: 跳转目标,
				'Set-Cookie': Cookie,
				'Cache-Control': 'no-store',
			},
		});
	}
	记录登录失败(请求);
	return 生成登录页(跳转目标, '密码错误，请重试', 401);
}

export type 权限校验结果 = { 通过: true; 是否经由Basic认证: boolean } | { 通过: false; 响应: Response };

/** 判断请求是否带有有效凭据 */
export async function 校验访问权限(请求: Request, url: URL, 密码: string): Promise<权限校验结果> {
	const 头密码 = 请求.headers.get(携带密码的请求头);
	if (头密码 !== null && (await 密码相等(头密码, 密码))) {
		return { 通过: true, 是否经由Basic认证: false };
	}
	const Basic密码 = 提取Basic密码(请求.headers.get('authorization'));
	if (Basic密码 !== null && (await 密码相等(Basic密码, 密码))) {
		return { 通过: true, 是否经由Basic认证: true };
	}
	const Cookies = 解析Cookie(请求);
	const 令牌 = Cookies.get(会话Cookie名);
	if (令牌 && (await 校验会话令牌(令牌, 密码))) {
		return { 通过: true, 是否经由Basic认证: false };
	}

	const 带有Fetch头 =
		请求.headers.has('sec-fetch-mode') || 请求.headers.has('sec-fetch-dest') || 请求.headers.has('sec-fetch-user');
	const 目标类型 = 请求.headers.get('sec-fetch-dest');
	const 是导航请求 = 带有Fetch头 && (目标类型 === null || ['document', 'iframe', 'frame', 'embed'].includes(目标类型));
	if (是导航请求) {
		return { 通过: false, 响应: 生成登录页(url.pathname + url.search) };
	}

	const 附加头: Record<string, string> = {};
	if (!请求.headers.has('sec-fetch-mode') && !请求.headers.has('sec-fetch-dest')) {
		附加头['WWW-Authenticate'] = 'Basic realm="cf-workers-proxy"';
	}
	return {
		通过: false,
		响应: new Response('此代理需要访问密码。请通过 X-Proxy-Auth 请求头或 HTTP Basic 认证提供密码。', {
			status: 401,
			headers: {
				'Content-Type': 'text/plain; charset=utf-8',
				'Cache-Control': 'no-store',
				...附加头,
			},
		}),
	};
}
