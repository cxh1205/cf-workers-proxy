import * as z from 'zod';

export type 环境名称 = 'production' | 'staging' | 'development';
export type 代理协议 = 'http://' | 'https://';

export interface ProxyConfig {
	ENVIRONMENT: 环境名称;
	PASSWORD: string;
	PROXY_HOSTNAME: string;
	PROXY_PROTOCOL: 代理协议;
	PROXY_RESOURCE_DOMAINS: string[];
	PROXY_REDIRECT_DOMAINS: Record<string, string>;
	WECHAT_CHECK_FILE_NAME?: string;
	WECHAT_CHECK_FILE_CONTENT?: string;
	WECHAT_CHECK_FILE_MODIFY_TIME?: string;
	TIMEOUT_SECONDS: number;
	MAX_RETRIES: number;
	RETRY_DELAY_MS: number;
	PROXY_REWRITE_JSON: boolean;
	PROXY_REWRITE_DATA_BLOCKS: boolean;
	PROXY_INJECT_CLIENT_SCRIPT: boolean;
	PROXY_INJECT_WORKER_SCRIPT: boolean;
	/** 派生字段：主站与所有允许用路径前缀形式访问的主机 */
	ALLOWED_PATH_HOSTS: Set<string>;
}

function 未设置(val: unknown): boolean {
	if (val === undefined || val === null) return true;
	if (typeof val === 'string' && val.trim() === '') return true;
	return false;
}

/** 兼容已经是对象/数组 与 需要解析的 JSON 字符串 两种情况 */
function flexibleJson<T extends z.ZodTypeAny>(schema: T) {
	return z.preprocess((val, ctx) => {
		if (未设置(val)) return undefined;
		if (typeof val === 'object') return val;
		if (typeof val === 'string') {
			try {
				return JSON.parse(val.trim());
			} catch {
				ctx.addIssue({
					code: 'custom',
					message: '不是合法的 JSON 字符串',
					fatal: true,
				});
				return z.NEVER;
			}
		}
		return val;
	}, schema.optional());
}

function 整数参数(默认值: number, 最小值: number) {
	return z.preprocess((val) => {
		if (未设置(val)) return 默认值;
		let 数字: number;
		if (typeof val === 'number') {
			数字 = val;
		} else if (typeof val === 'string') {
			数字 = Number(val.trim());
		} else {
			return 默认值;
		}
		if (!Number.isInteger(数字) || 数字 < 最小值) return 默认值;
		return 数字;
	}, z.number());
}

function 布尔参数(默认值: boolean) {
	return z.preprocess((val) => {
		if (未设置(val)) return 默认值;
		if (typeof val === 'boolean') return val;
		if (typeof val === 'string') {
			const 文本 = val.trim().toLowerCase();
			if (文本 === '') return 默认值;
			return 文本 === 'true' || 文本 === '1';
		}
		return Boolean(val);
	}, z.boolean());
}

function 规范化主机值(原始值: string): string | null {
	let 值 = 原始值.trim().toLowerCase();
	值 = 值.replace(/^https?:\/\//, '');
	const 斜杠位置 = 值.indexOf('/');
	if (斜杠位置 !== -1) 值 = 值.slice(0, 斜杠位置);
	if (!值) return null;
	try {
		const 解析结果 = new URL('https://' + 值 + '/');
		if (解析结果.username || 解析结果.password) return null;
		if (解析结果.pathname !== '/' || 解析结果.search || 解析结果.hash) return null;
		if (解析结果.host === 值) return 解析结果.host;
		// 原值带 :80 或 :443 而 URL 去掉了默认端口时，视为相同
		if (解析结果.host + ':443' === 值 || 解析结果.host + ':80' === 值) return 解析结果.host;
		return null;
	} catch {
		return null;
	}
}

function 规范化跳转映射(原始映射: Record<string, string>): Record<string, string> {
	const 结果: Record<string, string> = {};
	for (const [原始键, 原始值] of Object.entries(原始映射)) {
		const 键 = 原始键.trim().toLowerCase();
		if (!键) continue;
		if (typeof 原始值 !== 'string') {
			throw new Error(`代理参数设置错误：PROXY_REDIRECT_DOMAINS 中 "${原始键}" 的值无效`);
		}
		const 值 = 规范化主机值(原始值);
		if (值 === null) {
			throw new Error(`代理参数设置错误：PROXY_REDIRECT_DOMAINS 中 "${原始键}" 的值 "${原始值}" 不是合法的主机名或主机名加端口`);
		}
		结果[键] = 值;
	}
	return 结果;
}

const 配置Schema = z.object({
	ENVIRONMENT: z.preprocess(
		(val) => (未设置(val) ? 'production' : typeof val === 'string' ? val.trim() : val),
		z.enum(['production', 'staging', 'development']),
	),
	PASSWORD: z.preprocess((val) => (未设置(val) ? '' : val), z.string()),
	PROXY_HOSTNAME: z.preprocess(
		(val) => (未设置(val) ? '' : typeof val === 'string' ? val.trim() : val),
		z.string().min(1, 'PROXY_HOSTNAME 必填'),
	).transform((val) => val.toLowerCase()),
	PROXY_PROTOCOL: z.preprocess(
		(val) => (未设置(val) ? 'https://' : typeof val === 'string' ? val.trim().toLowerCase() : val),
		z.enum(['http://', 'https://']),
	),
	PROXY_RESOURCE_DOMAINS: flexibleJson(z.array(z.string())).transform((val) =>
		(val ?? []).map((项) => 项.trim().toLowerCase()).filter((项) => 项 !== ''),
	),
	PROXY_REDIRECT_DOMAINS: flexibleJson(z.record(z.string(), z.string())).transform((val) => 规范化跳转映射(val ?? {})),
	PROXY_DOMAINS: flexibleJson(z.record(z.string(), z.string())).transform((val) => 规范化跳转映射(val ?? {})),
	WECHAT_CHECK_FILE_NAME: z.preprocess((val) => (未设置(val) ? undefined : val), z.string().optional()),
	WECHAT_CHECK_FILE_CONTENT: z.preprocess((val) => (未设置(val) ? undefined : val), z.string().optional()),
	WECHAT_CHECK_FILE_MODIFY_TIME: z.preprocess((val) => (未设置(val) ? undefined : val), z.string().optional()),
	TIMEOUT_SECONDS: 整数参数(30, 1),
	MAX_RETRIES: 整数参数(3, 1),
	RETRY_DELAY_MS: 整数参数(500, 0),
	PROXY_REWRITE_JSON: 布尔参数(false),
	PROXY_REWRITE_DATA_BLOCKS: 布尔参数(false),
	PROXY_INJECT_CLIENT_SCRIPT: 布尔参数(true),
	PROXY_INJECT_WORKER_SCRIPT: 布尔参数(false),
});

export function 解析配置(env: unknown): ProxyConfig {
	const 结果 = 配置Schema.safeParse(env ?? {});
	if (!结果.success) {
		let 详情: string;
		try {
			详情 = JSON.stringify(结果.error.format(), null, 2);
		} catch {
			详情 = String(结果.error.message);
		}
		throw new Error(`代理参数设置错误：${详情}`);
	}
	const 原始 = 结果.data;
	const 跳转域名 = Object.keys(原始.PROXY_REDIRECT_DOMAINS).length > 0 ? 原始.PROXY_REDIRECT_DOMAINS : 原始.PROXY_DOMAINS;
	const 主机集合 = new Set<string>([原始.PROXY_HOSTNAME, ...原始.PROXY_RESOURCE_DOMAINS]);
	const 配置: ProxyConfig = {
		ENVIRONMENT: 原始.ENVIRONMENT,
		PASSWORD: 原始.PASSWORD,
		PROXY_HOSTNAME: 原始.PROXY_HOSTNAME,
		PROXY_PROTOCOL: 原始.PROXY_PROTOCOL,
		PROXY_RESOURCE_DOMAINS: 原始.PROXY_RESOURCE_DOMAINS,
		PROXY_REDIRECT_DOMAINS: 跳转域名,
		WECHAT_CHECK_FILE_NAME: 原始.WECHAT_CHECK_FILE_NAME,
		WECHAT_CHECK_FILE_CONTENT: 原始.WECHAT_CHECK_FILE_CONTENT,
		WECHAT_CHECK_FILE_MODIFY_TIME: 原始.WECHAT_CHECK_FILE_MODIFY_TIME,
		TIMEOUT_SECONDS: 原始.TIMEOUT_SECONDS,
		MAX_RETRIES: 原始.MAX_RETRIES,
		RETRY_DELAY_MS: 原始.RETRY_DELAY_MS,
		PROXY_REWRITE_JSON: 原始.PROXY_REWRITE_JSON,
		PROXY_REWRITE_DATA_BLOCKS: 原始.PROXY_REWRITE_DATA_BLOCKS,
		PROXY_INJECT_CLIENT_SCRIPT: 原始.PROXY_INJECT_CLIENT_SCRIPT,
		PROXY_INJECT_WORKER_SCRIPT: 原始.PROXY_INJECT_WORKER_SCRIPT,
		ALLOWED_PATH_HOSTS: 主机集合,
	};
	return 配置;
}

const 配置缓存 = new WeakMap<object, ProxyConfig>();

/** 按 env 对象的引用缓存解析结果，同一个对象只解析一次 */
export function 获取配置(env: unknown): ProxyConfig {
	const 可作为键 = typeof env === 'object' && env !== null;
	if (可作为键) {
		const 已缓存 = 配置缓存.get(env as object);
		if (已缓存) return 已缓存;
	}
	const 配置 = 解析配置(env);
	if (可作为键) 配置缓存.set(env as object, 配置);
	return 配置;
}
