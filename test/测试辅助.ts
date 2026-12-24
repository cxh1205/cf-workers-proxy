import { vi } from 'vitest';
import { 解析配置, type ProxyConfig } from '../src/config';

/** 生成环境变量对象 */
export function 创建环境(覆盖: Record<string, unknown> = {}): Record<string, unknown> {
	return { PROXY_HOSTNAME: 'example.com', ...覆盖 };
}

/** 生成配置对象 */
export function 创建配置(覆盖: Record<string, unknown> = {}): ProxyConfig {
	return 解析配置(创建环境(覆盖));
}

/** 生成执行上下文，可以等待后台任务 */
export function 创建执行上下文() {
	const 等待任务: Promise<unknown>[] = [];
	const 上下文 = {
		waitUntil(任务: Promise<unknown>) {
			等待任务.push(任务);
		},
		passThroughOnException() {},
		async 等待后台完成() {
			await Promise.allSettled(等待任务);
			等待任务.length = 0;
		},
	};
	return 上下文 as unknown as ExecutionContext & { 等待后台完成(): Promise<void> };
}

export interface 上游调用记录 {
	url: string;
	method: string;
	headers: Headers;
	body: BodyInit | null | undefined;
	signal: AbortSignal | null | undefined;
}

export type 上游处理函数 = (信息: 上游调用记录, 调用序号: number) => Response | Promise<Response>;

/** 替换全局的 fetch 并记录每次调用 */
export function 安装上游模拟(处理?: 上游处理函数) {
	const 记录: 上游调用记录[] = [];
	const 原fetch = globalThis.fetch;
	const 模拟函数 = vi.fn(async (输入: RequestInfo | URL, 初始化?: RequestInit) => {
		let 地址: string;
		if (typeof 输入 === 'string') 地址 = 输入;
		else if (输入 instanceof URL) 地址 = 输入.href;
		else 地址 = 输入.url;
		const 方法 = (初始化?.method ?? (输入 instanceof Request ? 输入.method : 'GET')).toUpperCase();
		const 头 = new Headers(初始化?.headers ?? (输入 instanceof Request ? 输入.headers : undefined));
		const 信息: 上游调用记录 = { url: 地址, method: 方法, headers: 头, body: 初始化?.body, signal: 初始化?.signal };
		记录.push(信息);
		if (处理) return await 处理(信息, 记录.length);
		return new Response('ok', { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' } });
	});
	globalThis.fetch = 模拟函数 as unknown as typeof fetch;
	return {
		记录,
		模拟函数,
		调用次数: () => 记录.length,
		恢复() {
			globalThis.fetch = 原fetch;
		},
	};
}

/** 把 URL 或 Request 转成缓存键字符串 */
function 取键(键: RequestInfo | URL | Request): string {
	if (typeof 键 === 'string') return 键;
	if (键 instanceof URL) return 键.href;
	return 键.url;
}

export class 内存缓存 {
	存储 = new Map<string, Response>();

	async match(键: RequestInfo | URL | Request): Promise<Response | undefined> {
		const 命中 = this.存储.get(取键(键));
		return 命中 ? 命中.clone() : undefined;
	}

	async put(键: RequestInfo | URL | Request, 响应: Response): Promise<void> {
		this.存储.set(取键(键), 响应.clone());
	}

	async delete(键: RequestInfo | URL | Request): Promise<boolean> {
		return this.存储.delete(取键(键));
	}
}

/** 替换全局的 caches，提供内存版缓存 */
export function 安装内存缓存() {
	const 缓存 = new 内存缓存();
	vi.stubGlobal('caches', { default: 缓存 });
	return {
		缓存,
		键列表: () => [...缓存.存储.keys()],
		恢复() {
			vi.unstubAllGlobals();
		},
	};
}

/** 拼接多个 Uint8Array */
export function 拼接字节(...片段: (Uint8Array | number[])[]): Uint8Array {
	const 总长度 = 片段.reduce((和, 段) => 和 + 段.length, 0);
	const 结果 = new Uint8Array(总长度);
	let 位置 = 0;
	for (const 段 of 片段) {
		结果.set(段, 位置);
		位置 += 段.length;
	}
	return 结果;
}
