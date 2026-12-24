import type { ProxyConfig } from './config';

export type 改写方式 = 'html' | '整体';

/* ============================ 基础工具 ============================ */

function 转义正则(文本: string): string {
	return 文本.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function 转义斜杠(文本: string): string {
	return 文本.replace(/\//g, '\\/');
}

function 代理源转WS(代理源: string): string {
	return 代理源.replace(/^http/, 'ws');
}

/* ============================ 目标地址解析 ============================ */

const 路径前缀正则 = /^\/https?(?::|%3a)/i;

/** 把请求路径和查询串解析为上游地址，不允许时返回 null */
export function 解析目标地址(路径: string, 查询串: string, 配置: ProxyConfig): URL | null {
	if (路径前缀正则.test(路径)) {
		let 原始 = 路径.slice(1);
		if (!/^https?:\/\//i.test(原始)) {
			try {
				原始 = decodeURIComponent(原始);
			} catch {
				return null;
			}
		}
		let 目标: URL;
		try {
			目标 = new URL(原始);
		} catch {
			return null;
		}
		if (目标.protocol !== 'http:' && 目标.protocol !== 'https:') return null;
		if (目标.username !== '' || 目标.password !== '') return null;
		if (!配置.ALLOWED_PATH_HOSTS.has(目标.host.toLowerCase())) return null;
		if (查询串) {
			if (!目标.search) {
				目标.search = 查询串;
			} else {
				目标.search = 目标.search + '&' + 查询串.replace(/^\?/, '');
			}
		}
		return 目标;
	}
	try {
		return new URL(配置.PROXY_PROTOCOL + 配置.PROXY_HOSTNAME + 路径 + 查询串);
	} catch {
		return null;
	}
}

/** 把上游返回的地址映射为代理地址，无法映射时返回 null */
export function 映射为代理地址(地址: string, 基准地址: string, 代理源: string, 配置: ProxyConfig): string | null {
	let 目标: URL;
	try {
		目标 = new URL(地址, 基准地址);
	} catch {
		return null;
	}
	const 主机 = 目标.host.toLowerCase();
	if (主机 === 配置.PROXY_HOSTNAME) {
		return 代理源 + 目标.pathname + 目标.search + 目标.hash;
	}
	if (配置.ALLOWED_PATH_HOSTS.has(主机)) {
		return 代理源 + '/' + 目标.href;
	}
	return null;
}

/* ============================ 整段文本地址改写 ============================ */

interface 主机规则 {
	类型: '主站' | '资源';
	主机: string;
	正则: RegExp;
}

interface 地址改写规则 {
	主机规则列表: 主机规则[];
}

const 左边界 = '(?<![A-Za-z0-9_/.\\\\-])';
const 协议相对左边界 = '(?<![A-Za-z0-9_/.\\\\:-])';
const 右边界 = '(?![A-Za-z0-9_.:\\-])';
const 规则缓存 = new WeakMap<ProxyConfig, Map<string, 地址改写规则>>();

function 构建主机正则(主机: string): RegExp {
	const 转义主机 = 转义正则(主机);
	const 分支 = [
		'https?:\\/\\/' + 转义主机 + 右边界,
		'wss?:\\/\\/' + 转义主机 + 右边界,
		协议相对左边界 + '\\/\\/' + 转义主机 + 右边界,
		'https?%3a%2f%2f' + 转义主机 + '(?!%3a)' + 右边界,
		'https?:\\\\/\\\\/' + 转义主机 + 右边界,
	].join('|');
	return new RegExp(左边界 + '(?:' + 分支 + ')', 'gi');
}

function 获取地址改写规则(代理源: string, 配置: ProxyConfig): 地址改写规则 {
	let 按代理源 = 规则缓存.get(配置);
	if (!按代理源) {
		按代理源 = new Map<string, 地址改写规则>();
		规则缓存.set(配置, 按代理源);
	}
	let 规则 = 按代理源.get(代理源);
	if (!规则) {
		const 主机规则列表: 主机规则[] = [];
		主机规则列表.push({ 类型: '主站', 主机: 配置.PROXY_HOSTNAME, 正则: 构建主机正则(配置.PROXY_HOSTNAME) });
		for (const 主机 of 配置.PROXY_RESOURCE_DOMAINS) {
			if (主机 === 配置.PROXY_HOSTNAME) continue;
			主机规则列表.push({ 类型: '资源', 主机, 正则: 构建主机正则(主机) });
		}
		规则 = { 主机规则列表 };
		按代理源.set(代理源, 规则);
	}
	return 规则;
}

function 替换匹配文本(匹配文本: string, 规则信息: 主机规则, 代理源: string): string {
	const 是主站 = 规则信息.类型 === '主站';
	if (/^wss?:\/\//i.test(匹配文本)) {
		const 基 = 代理源转WS(代理源);
		return 是主站 ? 基 : 基 + '/https://' + 规则信息.主机;
	}
	if (/^https?:\/\//i.test(匹配文本)) {
		return 是主站 ? 代理源 : 代理源 + '/https://' + 规则信息.主机;
	}
	if (匹配文本.startsWith('//')) {
		return 是主站 ? 代理源 : 代理源 + '/https://' + 规则信息.主机;
	}
	if (/^https?%3a%2f%2f/i.test(匹配文本)) {
		const 原 = 是主站 ? 代理源 : 代理源 + '/https://' + 规则信息.主机;
		return encodeURIComponent(原);
	}
	// 斜杠转义写法
	const 原 = 是主站 ? 代理源 : 代理源 + '/https://' + 规则信息.主机;
	return 转义斜杠(原);
}

function 用正则替换(文本: string, 正则: RegExp, 替换: (匹配文本: string) => string): string {
	正则.lastIndex = 0;
	let 结果 = '';
	let 上次 = 0;
	let 匹配: RegExpExecArray | null;
	while ((匹配 = 正则.exec(文本)) !== null) {
		if (匹配[0].length === 0) {
			正则.lastIndex++;
			continue;
		}
		结果 += 文本.slice(上次, 匹配.index);
		结果 += 替换(匹配[0]);
		上次 = 匹配.index + 匹配[0].length;
	}
	if (上次 === 0) return 文本;
	return 结果 + 文本.slice(上次);
}

/** 对一段文本中指向主站和资源域名的地址进行替换 */
export function 改写文本中的地址(文本: string, 代理源: string, 配置: ProxyConfig): string {
	if (文本 === '') return 文本;
	if (!文本.includes('//') && !文本.includes('\\/') && !文本.includes('%3A') && !文本.includes('%3a')) return 文本;
	const 规则 = 获取地址改写规则(代理源, 配置);
	let 结果 = 文本;
	for (const 主机规则 of 规则.主机规则列表) {
		结果 = 用正则替换(结果, 主机规则.正则, (匹配文本) => 替换匹配文本(匹配文本, 主机规则, 代理源));
	}
	return 结果;
}

/* ============================ 跳转域名替换（只作用于链接） ============================ */

/** 只处理链接地址中的跳转域名映射，未命中返回 null */
export function 替换链接中的域名(地址: string, 配置: ProxyConfig): string | null {
	if (!地址) return null;
	const 是协议相对 = 地址.startsWith('//');
	const 待解析 = 是协议相对 ? 'https:' + 地址 : 地址;
	let 解析结果: URL;
	try {
		解析结果 = new URL(待解析);
	} catch {
		return null;
	}
	if (解析结果.protocol !== 'http:' && 解析结果.protocol !== 'https:') return null;
	const 主机 = 解析结果.host.toLowerCase();
	if (!Object.hasOwn(配置.PROXY_REDIRECT_DOMAINS, 主机)) return null;
	const 替换主机 = 配置.PROXY_REDIRECT_DOMAINS[主机];
	解析结果.host = 替换主机;
	let 输出 = 解析结果.href;
	if (是协议相对) 输出 = 输出.replace(/^https:/, '');
	return 输出;
}

/* ============================ HTML 改写 ============================ */

interface 标签属性信息 {
	名称: string;
	值: string;
	值开始: number;
	值结束: number;
	引号: string;
}

function 解析标签属性(标签: string): 标签属性信息[] {
	const 列表: 标签属性信息[] = [];
	if (标签.length < 2) return 列表;
	const 首字符 = 标签[1];
	if (首字符 === '/' || 首字符 === '!' || 首字符 === '?') return 列表;
	let i = 1;
	while (i < 标签.length && !/[\s/>]/.test(标签[i])) i++;
	while (i < 标签.length) {
		while (i < 标签.length && /[\s/]/.test(标签[i])) i++;
		if (i >= 标签.length || 标签[i] === '>') break;
		const 名称开始 = i;
		while (i < 标签.length && !/[\s=/>]/.test(标签[i])) i++;
		const 名称 = 标签.slice(名称开始, i);
		let j = i;
		while (j < 标签.length && /\s/.test(标签[j])) j++;
		if (标签[j] === '=') {
			j++;
			while (j < 标签.length && /\s/.test(标签[j])) j++;
			const 引号 = 标签[j];
			if (引号 === '"' || 引号 === "'") {
				const 值开始 = j + 1;
				const 结束位置 = 标签.indexOf(引号, 值开始);
				const 值结束 = 结束位置 === -1 ? 标签.length : 结束位置;
				列表.push({ 名称, 值: 标签.slice(值开始, 值结束), 值开始, 值结束, 引号 });
				i = 结束位置 === -1 ? 标签.length : 结束位置 + 1;
			} else {
				const 值开始 = j;
				let k = j;
				while (k < 标签.length && !/[\s>]/.test(标签[k])) k++;
				列表.push({ 名称, 值: 标签.slice(值开始, k), 值开始, 值结束: k, 引号: '' });
				i = k;
			}
		} else {
			if (名称) 列表.push({ 名称, 值: '', 值开始: -1, 值结束: -1, 引号: '' });
			i = j;
		}
	}
	return 列表;
}

function 查找标签结束(html: string, 起始: number): number {
	let i = 起始;
	while (i < html.length) {
		const 字符 = html[i];
		if (字符 === '"' || 字符 === "'") {
			const 结束 = html.indexOf(字符, i + 1);
			if (结束 === -1) return -1;
			i = 结束 + 1;
			continue;
		}
		if (字符 === '>') return i;
		i++;
	}
	return -1;
}

function 提取标签名(标签: string): string {
	const 匹配 = /^<([A-Za-z][A-Za-z0-9:-]*)/.exec(标签);
	return 匹配 ? 匹配[1].toLowerCase() : '';
}

function 查找结束标签(html: string, 起点: number, 标签名: string): { 开始: number; 结束: number } {
	const 正则 = new RegExp('</' + 标签名 + '(?=[\\s/>])', 'gi');
	正则.lastIndex = 起点;
	const 匹配 = 正则.exec(html);
	if (!匹配) return { 开始: html.length, 结束: html.length };
	const 结束 = html.indexOf('>', 匹配.index);
	return { 开始: 匹配.index, 结束: 结束 === -1 ? html.length : 结束 + 1 };
}

function 是否改写脚本内容(标签: string, 标签名: string, 允许改写数据块: boolean): boolean {
	if (允许改写数据块) return true;
	const 属性列表 = 解析标签属性(标签);
	const 类型属性 = 属性列表.find((属性) => 属性.名称.toLowerCase() === 'type');
	if (!类型属性) return true;
	const 类型 = 类型属性.值.trim().toLowerCase();
	if (类型 === '') return true;
	if (类型.includes('javascript') || 类型.includes('ecmascript')) return true;
	if (标签名 === 'script' && 类型.includes('module')) return true;
	if (标签名 === 'style' && 类型 === 'text/css') return true;
	if (类型 === 'importmap') return true;
	return false;
}

function 改写链接标签(标签: string, 配置: ProxyConfig): string {
	if (Object.keys(配置.PROXY_REDIRECT_DOMAINS).length === 0) return 标签;
	const 属性列表 = 解析标签属性(标签);
	const href属性 = 属性列表.find((属性) => 属性.名称.toLowerCase() === 'href' && 属性.值开始 >= 0);
	if (!href属性) return 标签;
	const 新值 = 替换链接中的域名(href属性.值, 配置);
	if (新值 === null) return 标签;
	return 标签.slice(0, href属性.值开始) + 新值 + 标签.slice(href属性.值结束);
}

/** 只改写浏览器会当作地址使用的位置，其余内容原样保留 */
export function 改写HTML(html: string, 代理源: string, 配置: ProxyConfig, 允许改写数据块 = false): string {
	let 结果 = '';
	let i = 0;
	const 长度 = html.length;
	while (i < 长度) {
		const 标签开始 = html.indexOf('<', i);
		if (标签开始 === -1) {
			结果 += html.slice(i);
			break;
		}
		if (标签开始 > i) 结果 += html.slice(i, 标签开始);

		if (html.startsWith('<!--', 标签开始)) {
			const 注释结束 = html.indexOf('-->', 标签开始 + 4);
			if (注释结束 === -1) {
				结果 += html.slice(标签开始);
				break;
			}
			结果 += html.slice(标签开始, 注释结束 + 3);
			i = 注释结束 + 3;
			continue;
		}

		const 下一个字符 = 标签开始 + 1 < 长度 ? html[标签开始 + 1] : '';
		if (!下一个字符 || !/[A-Za-z!/?]/.test(下一个字符)) {
			结果 += '<';
			i = 标签开始 + 1;
			continue;
		}

		const 标签结束位置 = 查找标签结束(html, 标签开始 + 1);
		if (标签结束位置 === -1) {
			结果 += html.slice(标签开始);
			break;
		}

		const 原标签 = html.slice(标签开始, 标签结束位置 + 1);
		const 标签名 = 提取标签名(原标签);
		let 改写后标签 = 改写文本中的地址(原标签, 代理源, 配置);
		if (标签名 === 'a' || 标签名 === 'area') {
			改写后标签 = 改写链接标签(改写后标签, 配置);
		}
		结果 += 改写后标签;
		i = 标签结束位置 + 1;

		if ((标签名 === 'script' || 标签名 === 'style') && !/\/>$/.test(原标签)) {
			const 需要改写内容 = 是否改写脚本内容(原标签, 标签名, 允许改写数据块);
			const 结束标签 = 查找结束标签(html, i, 标签名);
			const 内容 = html.slice(i, 结束标签.开始);
			结果 += 需要改写内容 ? 改写文本中的地址(内容, 代理源, 配置) : 内容;
			i = 结束标签.开始;
		}
	}
	return 结果;
}

/* ============================ 字符集处理 ============================ */

/** 检测响应字符集；无法按文本处理（如 UTF-16）时返回 null */
export function 检测字符集(内容类型: string, 字节: Uint8Array): string | null {
	if (字节.length >= 3 && 字节[0] === 0xef && 字节[1] === 0xbb && 字节[2] === 0xbf) return 'utf-8';
	if (字节.length >= 2 && ((字节[0] === 0xff && 字节[1] === 0xfe) || (字节[0] === 0xfe && 字节[1] === 0xff))) return null;

	const 参数匹配 = /;\s*charset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s]+))/i.exec(内容类型);
	if (参数匹配) {
		const 值 = (参数匹配[1] ?? 参数匹配[2] ?? 参数匹配[3] ?? '').trim().toLowerCase();
		if (值) return 值;
	}

	const 头部 = 字节.subarray(0, 4096);
	let 文本 = '';
	for (let i = 0; i < 头部.length; i++) 文本 += String.fromCharCode(头部[i]);

	const meta匹配 = /<meta\b[^>]*?\bcharset\s*=\s*["']?\s*([A-Za-z0-9._\-]+)/i.exec(文本);
	if (meta匹配) return meta匹配[1].toLowerCase();

	const xml匹配 = /<\?xml\s[^>]*?\bencoding\s*=\s*["']\s*([A-Za-z0-9._\-]+)/i.exec(文本);
	if (xml匹配) return xml匹配[1].toLowerCase();

	return 'utf-8';
}

/** 把 Content-Type 的 charset 参数替换为 utf-8，没有时追加 */
export function 声明为UTF8(内容类型: string): string {
	const 部分 = 内容类型.split(';');
	const 类型 = (部分.shift() ?? '').trim();
	let 已替换 = false;
	const 参数: string[] = [];
	for (const 原始段 of 部分) {
		const 段 = 原始段.trim();
		if (!段) continue;
		if (/^charset\s*=/i.test(段)) {
			if (!已替换) {
				参数.push('charset=utf-8');
				已替换 = true;
			}
		} else {
			参数.push(段);
		}
	}
	if (!已替换) 参数.push('charset=utf-8');
	return [类型, ...参数].filter((项) => 项 !== '').join('; ');
}

function 替换XML字符集声明(内容: string): string {
	const 正则 = /(<\?xml\s[^>]*?\bencoding\s*=\s*["'])([^"']+)(["'])/i;
	if (!正则.test(内容)) return 内容;
	return 内容.replace(正则, (_全部, 前: string, _值: string, 后: string) => 前 + 'utf-8' + 后);
}

/** 把找到的第一处字符集声明改成 utf-8 */
export function 替换字符集声明(内容: string, 改写方式: 改写方式): string {
	if (改写方式 === 'html') {
		const meta正则 = /(<meta\b[^>]*?\bcharset\s*=\s*["']?\s*)([A-Za-z0-9._:\-]+)/i;
		if (meta正则.test(内容)) {
			return 内容.replace(meta正则, (_全部, 前: string) => 前 + 'utf-8');
		}
		return 替换XML字符集声明(内容);
	}
	const css正则 = /(^@charset\s+["'])([^"']+)(["'])/;
	if (css正则.test(内容)) {
		return 内容.replace(css正则, (_全部, 前: string, _值: string, 后: string) => 前 + 'utf-8' + 后);
	}
	return 替换XML字符集声明(内容);
}

/* ============================ 改写方式选择 ============================ */

/** 根据 Content-Type 决定是否改写以及改写方式 */
export function 选择改写方式(内容类型: string | null | undefined, 允许改写JSON: boolean): 改写方式 | null {
	const 类型名 = (内容类型 ?? '').split(';')[0].trim().toLowerCase();
	if (类型名 === 'text/html' || 类型名 === 'application/xhtml+xml') return 'html';
	if (类型名.includes('javascript') || 类型名.includes('ecmascript') || 类型名 === 'text/css' || 类型名 === 'image/svg+xml') {
		return '整体';
	}
	if (类型名.endsWith('json')) return 允许改写JSON ? '整体' : null;
	return null;
}
