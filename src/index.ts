import { 获取配置, type ProxyConfig } from './config';
import { 校验访问权限, 处理登录请求, 登录路径 } from './auth';
import {
	解析目标地址,
	映射为代理地址,
	改写HTML,
	改写文本中的地址,
	检测字符集,
	声明为UTF8,
	替换字符集声明,
	选择改写方式,
} from './rewrite';
import { 构建上游请求头, 处理响应头, 纯文本响应 } from './headers';
import { 注入客户端脚本, 注入JavaScript客户端脚本 } from './client-script';
import { 请求上游 } from './upstream';
import { 获取默认缓存, 判定能否缓存, 生成缓存键, 生成待缓存响应, 还原缓存响应 } from './cache';

const 允许的方法 = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const 允许的方法列表 = 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS';
const 最大改写大小 = 8 * 1024 * 1024;
const JavaScript类型 = new Set([
	'text/javascript',
	'application/javascript',
	'application/x-javascript',
	'text/x-javascript',
	'text/ecmascript',
	'application/ecmascript',
]);

/** 按顺序检查请求是否合法，不通过时返回对应的纯文本响应 */
export function 校验请求(请求: Request): Response | null {
	const 方法 = 请求.method.toUpperCase();
	if (!允许的方法.has(方法)) {
		return 纯文本响应('不支持的请求方法', 405, { Allow: 允许的方法列表 });
	}
	const 原始地址 = 请求.url;
	let url: URL;
	try {
		url = new URL(原始地址);
	} catch {
		return 纯文本响应('无效的请求路径', 400);
	}
	if (url.pathname.length > 4096) {
		return 纯文本响应('请求路径过长', 414);
	}
	for (let i = 0; i < 原始地址.length; i++) {
		const 码 = 原始地址.charCodeAt(i);
		if (码 <= 0x1f || 码 === 0x7f) {
			return 纯文本响应('无效的请求路径', 400);
		}
	}
	let 原始路径 = 原始地址;
	if (原始路径.startsWith(url.origin)) 原始路径 = 原始路径.slice(url.origin.length);
	const 问号位置 = 原始路径.indexOf('?');
	if (问号位置 !== -1) 原始路径 = 原始路径.slice(0, 问号位置);
	原始路径 = 原始路径.replace(/\\/g, '/');
	if (/(^|\/)\.\.(\/|$)/.test(原始路径)) {
		return 纯文本响应('无效的请求路径', 400);
	}
	return null;
}

async function 处理请求(request: Request, env: unknown, ctx?: ExecutionContext): Promise<Response> {
	let 配置: ProxyConfig;
	try {
		配置 = 获取配置(env);
	} catch (错误) {
		console.error('代理配置错误', 错误);
		return 纯文本响应('代理配置错误', 500);
	}

	const url = new URL(request.url);
	const 代理源 = url.origin;
	const 是否HTTPS访问 = url.protocol === 'https:';

	if (
		配置.WECHAT_CHECK_FILE_NAME &&
		配置.WECHAT_CHECK_FILE_CONTENT &&
		配置.WECHAT_CHECK_FILE_MODIFY_TIME &&
		url.pathname === `/${配置.WECHAT_CHECK_FILE_NAME}`
	) {
		return new Response(配置.WECHAT_CHECK_FILE_CONTENT, {
			status: 200,
			headers: {
				'Content-Type': 'text/plain; charset=utf-8',
				'Cache-Control': 'max-age=0',
				Server: 'nginx/1.27.5',
				Date: new Date().toUTCString(),
				'Last-Modified': 配置.WECHAT_CHECK_FILE_MODIFY_TIME,
				Connection: 'keep-alive',
			},
		});
	}

	let 是否经由Basic认证 = false;
	if (配置.PASSWORD) {
		if (url.pathname === 登录路径) {
			return await 处理登录请求(request, url, 配置.PASSWORD);
		}
		const 权限结果 = await 校验访问权限(request, url, 配置.PASSWORD);
		if (!权限结果.通过) return 权限结果.响应;
		是否经由Basic认证 = 权限结果.是否经由Basic认证;
	}

	const 校验失败响应 = 校验请求(request);
	if (校验失败响应) return 校验失败响应;

	const 目标地址 = 解析目标地址(url.pathname, url.search, 配置);
	if (!目标地址) {
		return 纯文本响应('目标地址不在允许代理的范围内', 403);
	}

	const 方法 = request.method.toUpperCase();
	const 携带源站Cookie = request.headers.has('cookie') && 移除Cookie后非空(request.headers.get('cookie') ?? '');
	const 携带敏感头 =
		request.headers.has('authorization') || request.headers.has('range') || 携带源站Cookie;
	const 缓存 = 配置.ENVIRONMENT === 'development' ? null : 获取默认缓存();
	const 允许使用缓存 =
		缓存 !== null && 方法 === 'GET' && !携带敏感头 && !request.headers.has('upgrade');
	let 缓存键: Request | null = null;
	if (允许使用缓存 && 缓存) {
		缓存键 = 生成缓存键(目标地址, 代理源, 配置);
		try {
			const 命中缓存 = await 缓存.match(缓存键);
			if (命中缓存) return 还原缓存响应(命中缓存);
		} catch (错误) {
			console.warn('读取缓存失败', 错误);
		}
	}

	const 上游请求头 = 构建上游请求头(request, 代理源, 配置, 目标地址, 是否经由Basic认证);
	const 请求体 = 方法 === 'GET' || 方法 === 'HEAD' ? null : request.body;
	const 上游结果 = await 请求上游({
		目标地址,
		方法,
		请求头: 上游请求头,
		请求体,
		超时秒数: 配置.TIMEOUT_SECONDS,
		最大尝试次数: 配置.MAX_RETRIES,
		重试间隔毫秒: 配置.RETRY_DELAY_MS,
	});
	const 上游响应 = 上游结果.响应;
	if (上游结果.是否本地生成) return 上游响应;
	if (上游响应.status === 101) return 上游响应;

	const 响应头 = 处理响应头(上游响应.headers, 是否HTTPS访问);

	const 无响应体 =
		方法 === 'HEAD' ||
		上游响应.status === 204 ||
		上游响应.status === 205 ||
		上游响应.status === 304 ||
		上游响应.body === null;

	if (上游响应.status >= 300 && 上游响应.status < 400) {
		const 原位置 = 上游响应.headers.get('location');
		if (原位置 !== null) {
			const 映射后 = 映射为代理地址(原位置, 目标地址.href, 代理源, 配置);
			if (映射后 !== null) 响应头.set('location', 映射后);
			if (!无响应体) {
				try {
					await 上游响应.body?.cancel();
				} catch {
					/* ignore */
				}
			}
			return new Response(null, {
				status: 上游响应.status,
				statusText: 上游响应.statusText,
				headers: 响应头,
			});
		}
	}

	const 内容类型 = 上游响应.headers.get('content-type');
	const 改写方式 = 选择改写方式(内容类型, 配置.PROXY_REWRITE_JSON);
	const 内容处置 = 上游响应.headers.get('content-disposition') ?? '';
	const 用户代理 = request.headers.get('user-agent') ?? '';
	const 原始长度 = Number(上游响应.headers.get('content-length'));
	const 长度过大 = Number.isFinite(原始长度) && 原始长度 > 最大改写大小;
	const 应改写 =
		!无响应体 &&
		上游响应.status !== 206 &&
		!内容处置.toLowerCase().includes('attachment') &&
		!request.headers.has('git-protocol') &&
		!用户代理.startsWith('git/') &&
		改写方式 !== null &&
		!长度过大;

	let 响应体: BodyInit | null = null;
	if (!应改写) {
		响应体 = 无响应体 ? null : 上游响应.body;
	} else {
		const 原始字节 = new Uint8Array(await 上游响应.arrayBuffer());
		const 字符集 = 检测字符集(内容类型 ?? '', 原始字节);
		let 文本: string | null = null;
		if (字符集 !== null) {
			try {
				const 解码器 = new TextDecoder(字符集);
				文本 = 解码器.decode(原始字节);
			} catch {
				文本 = null;
			}
		}
		if (文本 === null) {
			响应体 = 原始字节;
		} else {
			let 结果 =
				改写方式 === 'html'
					? 改写HTML(文本, 代理源, 配置, 配置.PROXY_REWRITE_DATA_BLOCKS)
					: 改写文本中的地址(文本, 代理源, 配置);
			const 基础类型 = (内容类型 ?? '').split(';')[0].trim().toLowerCase();
			if (改写方式 === 'html' && 配置.PROXY_INJECT_CLIENT_SCRIPT && 基础类型 === 'text/html') {
				结果 = 注入客户端脚本(结果, 配置);
			} else if (
				配置.PROXY_INJECT_CLIENT_SCRIPT &&
				配置.PROXY_INJECT_WORKER_SCRIPT &&
				JavaScript类型.has(基础类型)
			) {
				结果 = 注入JavaScript客户端脚本(结果, 配置);
			}
			if (字符集 !== null && 字符集.toLowerCase() !== 'utf-8') {
				结果 = 替换字符集声明(结果, 改写方式);
			}
			响应头.set('content-type', 声明为UTF8(内容类型 ?? ''));
			响应头.delete('content-encoding');
			响应头.delete('content-length');
			响应体 = 结果;
		}
	}

	const 最终响应 = new Response(响应体, {
		status: 上游响应.status,
		statusText: 上游响应.statusText,
		headers: 响应头,
	});

	if (允许使用缓存 && 缓存 && 缓存键) {
		const 缓存判定 = 判定能否缓存(
			new Response(null, { status: 上游响应.status, headers: 响应头 }),
			目标地址.pathname,
			携带敏感头,
		);
		if (缓存判定.可缓存) {
			try {
				const 缓存副本 = 最终响应.clone();
				const 待缓存响应 = 生成待缓存响应(缓存副本.body, 缓存副本.headers, 缓存判定.存活秒数);
				const 写入任务 = 缓存.put(缓存键, 待缓存响应).catch((错误: unknown) => {
					console.warn('写入缓存失败', 错误);
				});
				if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(写入任务);
				else await 写入任务;
			} catch (错误) {
				console.warn('写入缓存失败', 错误);
			}
		}
	}

	return 最终响应;
}

function 移除Cookie后非空(Cookie头: string): boolean {
	for (const 段 of Cookie头.split(';')) {
		const 内容 = 段.trim();
		if (!内容) continue;
		const 等号 = 内容.indexOf('=');
		const 名 = (等号 === -1 ? 内容 : 内容.slice(0, 等号)).trim();
		if (名 !== '__proxy_auth') return true;
	}
	return false;
}

export default {
	async fetch(request: Request, env: unknown, ctx?: ExecutionContext): Promise<Response> {
		try {
			return await 处理请求(request, env, ctx);
		} catch (错误) {
			console.error('代理内部错误', 错误);
			return 纯文本响应('代理内部错误', 500);
		}
	},
} satisfies ExportedHandler<Env>;
