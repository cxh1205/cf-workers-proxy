import type { ProxyConfig } from './config';

const 静态资源扩展名 = new Set([
	'css', 'js', 'mjs', 'map', 'wasm', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp', 'tif', 'tiff',
	'woff', 'woff2', 'eot', 'ttf', 'otf', 'mp4', 'webm', 'ogv', 'mp3', 'ogg', 'oga', 'wav', 'm4a', 'flac', 'pdf', 'zip',
	'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'tar', 'exe', 'dmg', 'deb', 'rpm', 'apk',
]);

const 最长存活秒数 = 7 * 24 * 60 * 60;
const 静态资源存活秒数 = 5 * 60;

/** caches 存在时返回 caches.default，否则返回 null */
export function 获取默认缓存(): Cache | null {
	try {
		const 全局 = globalThis as unknown as { caches?: { default?: Cache } };
		if (全局.caches && 全局.caches.default) return 全局.caches.default;
	} catch {
		/* ignore */
	}
	return null;
}

function 解析缓存指令(缓存控制: string): Map<string, string | true> {
	const 指令 = new Map<string, string | true>();
	for (const 原始段 of 缓存控制.split(',')) {
		const 段 = 原始段.trim();
		if (!段) continue;
		const 等号 = 段.indexOf('=');
		if (等号 === -1) {
			指令.set(段.toLowerCase(), true);
		} else {
			const 名 = 段.slice(0, 等号).trim().toLowerCase();
			const 值 = 段.slice(等号 + 1).trim().replace(/^"|"$/g, '');
			指令.set(名, 值);
		}
	}
	return 指令;
}

function 是否静态资源路径(路径: string): boolean {
	const 最后斜杠 = 路径.lastIndexOf('/');
	const 文件名 = 最后斜杠 === -1 ? 路径 : 路径.slice(最后斜杠 + 1);
	const 点 = 文件名.lastIndexOf('.');
	if (点 === -1) return false;
	const 扩展名 = 文件名.slice(点 + 1).toLowerCase();
	return 静态资源扩展名.has(扩展名);
}

export interface 缓存判定结果 {
	可缓存: boolean;
	存活秒数: number;
}

/** 判断响应能否写入缓存 */
export function 判定能否缓存(响应: Response, 路径: string, 携带敏感头: boolean): 缓存判定结果 {
	if (携带敏感头) return { 可缓存: false, 存活秒数: 0 };
	if (响应.status !== 200) return { 可缓存: false, 存活秒数: 0 };
	if (响应.headers.has('set-cookie')) return { 可缓存: false, 存活秒数: 0 };
	const 指令 = 解析缓存指令(响应.headers.get('cache-control') ?? '');
	if (指令.has('private') || 指令.has('no-store') || 指令.has('no-cache')) return { 可缓存: false, 存活秒数: 0 };
	const Vary = 响应.headers.get('vary');
	if (Vary !== null) {
		for (const 项 of Vary.split(',')) {
			const 名称 = 项.trim().toLowerCase();
			if (名称 === '') continue;
			if (名称 !== 'accept-encoding') return { 可缓存: false, 存活秒数: 0 };
		}
	}
	const 取秒数 = (名: string): number | null => {
		const 值 = 指令.get(名);
		if (typeof 值 !== 'string' || !/^\d+$/.test(值)) return null;
		return Number(值);
	};
	const sMaxAge = 取秒数('s-maxage');
	const maxAge = 取秒数('max-age');
	let 存活 = 0;
	if (sMaxAge !== null) 存活 = sMaxAge;
	else if (maxAge !== null) 存活 = maxAge;
	else 存活 = 是否静态资源路径(路径) ? 静态资源存活秒数 : 0;
	if (存活 <= 0) return { 可缓存: false, 存活秒数: 0 };
	存活 = Math.min(存活, 最长存活秒数);
	return { 可缓存: true, 存活秒数: 存活 };
}

/** 计算影响改写结果的配置签名（FNV-1a 32 位），配置变化时缓存键随之变化 */
export function 生成配置签名(配置: ProxyConfig): string {
  const 文本 = JSON.stringify([
    'cfg1',
    配置.PROXY_HOSTNAME,
    配置.PROXY_PROTOCOL,
    配置.PROXY_RESOURCE_DOMAINS,
    配置.PROXY_REDIRECT_DOMAINS,
    配置.PROXY_REWRITE_JSON,
    配置.PROXY_REWRITE_DATA_BLOCKS,
    配置.PROXY_INJECT_CLIENT_SCRIPT,
    配置.PROXY_INJECT_WORKER_SCRIPT,
  ]);
  let 哈希 = 0x811c9dc5;
  for (let i = 0; i < 文本.length; i++) {
    哈希 ^= 文本.charCodeAt(i);
    哈希 = Math.imul(哈希, 0x01000193) >>> 0;
  }
  return 哈希.toString(16).padStart(8, '0');
}

/** 生成 https://cache.internal/<编码后的目标地址>?origin=<编码后的代理源>&cfg=<配置签名> 作为缓存键 */
export function 生成缓存键(目标地址: URL | string, 代理源: string, 配置?: ProxyConfig): Request {
  const 地址 = typeof 目标地址 === 'string' ? 目标地址 : 目标地址.href;
  const 签名 = 配置 ? `&cfg=${生成配置签名(配置)}` : '';
  return new Request(`https://cache.internal/${encodeURIComponent(地址)}?origin=${encodeURIComponent(代理源)}${签名}`);
}

/** 生成写入缓存的副本 */
export function 生成待缓存响应(
	响应体: BodyInit | null,
	响应头: Headers | Record<string, string>,
	存活秒数: number,
): Response {
	const 头 = 响应头 instanceof Headers ? new Headers(响应头) : new Headers(响应头);
	const 原缓存控制 = 头.get('cache-control');
	if (原缓存控制 !== null) 头.set('x-proxy-original-cache-control', 原缓存控制);
	else 头.delete('x-proxy-original-cache-control');
	头.set('cache-control', `public, max-age=${存活秒数}`);
	return new Response(响应体, { status: 200, headers: 头 });
}

/** 命中缓存后把 Cache-Control 还原为原来的值，删除内部头 */
export function 还原缓存响应(响应: Response): Response {
	const 头 = new Headers(响应.headers);
	const 原缓存控制 = 头.get('x-proxy-original-cache-control');
	头.delete('x-proxy-original-cache-control');
	if (原缓存控制 !== null) 头.set('cache-control', 原缓存控制);
	else 头.delete('cache-control');
	return new Response(响应.body, { status: 响应.status, statusText: 响应.statusText, headers: 头 });
}
