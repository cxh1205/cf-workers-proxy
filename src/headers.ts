import { 移除会话Cookie } from './auth';
import { 解析目标地址 } from './rewrite';
import type { ProxyConfig } from './config';

const 丢弃的请求头 = new Set([
	'host',
	'connection',
	'keep-alive',
	'proxy-connection',
	'te',
	'trailer',
	'transfer-encoding',
	'proxy-authorization',
	'x-forwarded-for',
	'x-forwarded-proto',
	'x-forwarded-host',
	'x-real-ip',
	'true-client-ip',
	'cdn-loop',
]);

const 删除的响应头 = new Set([
	'content-security-policy',
	'content-security-policy-report-only',
	'report-to',
	'reporting-endpoints',
	'strict-transport-security',
	'nel',
]);

/** 返回指定状态码的纯文本响应 */
export function 纯文本响应(内容: string, 状态码: number, 附加头?: Record<string, string> | Headers): Response {
	const 头 = new Headers();
	头.set('Content-Type', 'text/plain; charset=utf-8');
	头.set('Cache-Control', 'no-store');
	if (附加头) {
		const 附加 = 附加头 instanceof Headers ? 附加头 : new Headers(附加头);
		附加.forEach((值, 名称) => 头.set(名称, 值));
	}
	return new Response(内容, { status: 状态码, headers: 头 });
}

/** 把代理地址形式的地址还原为上游地址，无法还原返回 null */
function 还原为上游地址(地址: string, 代理源: string, 配置: ProxyConfig): URL | null {
	let 解析结果: URL;
	try {
		解析结果 = new URL(地址);
	} catch {
		return null;
	}
	if (解析结果.origin !== 代理源) return null;
	return 解析目标地址(解析结果.pathname, 解析结果.search, 配置);
}

/** 构建发往上游的请求头 */
export function 构建上游请求头(
	原始请求: Request,
	代理源: string,
	配置: ProxyConfig,
	目标地址: URL,
	是否经由Basic认证: boolean,
): Headers {
	const 结果 = new Headers();
	原始请求.headers.forEach((值, 名称) => {
		const 小写 = 名称.toLowerCase();
		if (丢弃的请求头.has(小写)) return;
		if (小写 === 'x-proxy-auth') return;
		if (小写.startsWith('cf-')) return;
		if (是否经由Basic认证 && 小写 === 'authorization') return;
		结果.set(名称, 值);
	});

	结果.set('host', 目标地址.host);

	const Cookie头 = 原始请求.headers.get('cookie');
	if (Cookie头 !== null) {
		const 清理后 = 移除会话Cookie(Cookie头);
		if (清理后) 结果.set('cookie', 清理后);
		else 结果.delete('cookie');
	}

	const Referer = 原始请求.headers.get('referer');
	if (Referer !== null) {
		let 同源 = false;
		try {
			同源 = new URL(Referer).origin === 代理源;
		} catch {
			同源 = false;
		}
		if (同源) {
			const 上游 = 还原为上游地址(Referer, 代理源, 配置);
			if (上游) 结果.set('referer', 上游.href);
			else 结果.delete('referer');
		} else {
			结果.set('referer', Referer);
		}
	}

	const Origin = 原始请求.headers.get('origin');
	if (Origin !== null) {
		let 同源 = false;
		try {
			同源 = new URL(Origin).origin === 代理源;
		} catch {
			同源 = false;
		}
		if (同源) {
			const 上游 = 还原为上游地址(Origin, 代理源, 配置);
			if (上游) 结果.set('origin', 上游.origin);
			else 结果.delete('origin');
		} else {
			结果.set('origin', Origin);
		}
	}

	return 结果;
}

function 改写SetCookie(原始: string, 是否HTTPS访问: boolean): string {
	const 部分 = 原始
		.split(';')
		.map((段) => 段.trim())
		.filter((段) => 段 !== '');
	if (部分.length === 0) return 原始;
	const 名值 = 部分[0];
	const 属性 = 部分.slice(1).filter((属性) => {
		const 名称 = 属性.split('=')[0].trim().toLowerCase();
		if (名称 === 'domain') return false;
		if (!是否HTTPS访问 && 名称 === 'secure') return false;
		return true;
	});
	return [名值, ...属性].join('; ');
}

/** 整理返回给浏览器的响应头 */
export function 处理响应头(上游响应头: Headers, 是否HTTPS访问: boolean): Headers {
	const 结果 = new Headers();
	上游响应头.forEach((值, 名称) => {
		const 小写 = 名称.toLowerCase();
		if (删除的响应头.has(小写)) return;
		if (小写 === 'set-cookie') return;
		结果.append(名称, 值);
	});
	const Cookies = typeof 上游响应头.getSetCookie === 'function' ? 上游响应头.getSetCookie() : [];
	for (const Cookie of Cookies) {
		结果.append('set-cookie', 改写SetCookie(Cookie, 是否HTTPS访问));
	}
	return 结果;
}
