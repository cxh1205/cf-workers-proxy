import { 纯文本响应 } from './headers';

export interface 上游请求选项 {
	目标地址: URL | string;
	方法: string;
	请求头: Headers;
	请求体?: BodyInit | null;
	超时秒数: number;
	最大尝试次数: number;
	重试间隔毫秒: number;
}

export interface 上游请求结果 {
	响应: Response;
	是否本地生成: boolean;
}

function 等待(毫秒: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, 毫秒));
}

const 幂等方法 = new Set(['GET', 'HEAD', 'OPTIONS']);

/** 带超时和重试的上游请求 */
export async function 请求上游(选项: 上游请求选项): Promise<上游请求结果> {
	const 方法 = 选项.方法.toUpperCase();
	const 无请求体 = 选项.请求体 === undefined || 选项.请求体 === null;
	const 可否重试 = 无请求体 && 幂等方法.has(方法);
	const 最大尝试次数 = 可否重试 ? Math.max(1, Math.floor(选项.最大尝试次数)) : 1;
	const 目标 = typeof 选项.目标地址 === 'string' ? 选项.目标地址 : 选项.目标地址.href;
	const 超时毫秒 = Math.max(0.001, 选项.超时秒数) * 1000;
	const 重试间隔 = Math.max(0, 选项.重试间隔毫秒);

	for (let 第几次 = 1; 第几次 <= 最大尝试次数; 第几次++) {
		const 控制器 = new AbortController();
		const 定时器 = setTimeout(() => 控制器.abort(), 超时毫秒);
		try {
			const 初始化: RequestInit & { cf?: { http3: boolean } } = {
				method: 方法,
				headers: 选项.请求头,
				body: 可否重试 ? null : (选项.请求体 ?? null),
				redirect: 'manual',
				signal: 控制器.signal,
				cf: { http3: true },
			};
			const 响应 = await fetch(目标, 初始化);
			clearTimeout(定时器);
			const 应重试 = (响应.status >= 500 || 响应.status === 429) && 可否重试 && 第几次 < 最大尝试次数;
			if (应重试) {
				try {
					await 响应.body?.cancel();
				} catch {
					/* ignore */
				}
				await 等待(重试间隔 * 第几次);
				continue;
			}
			return { 响应, 是否本地生成: false };
		} catch {
			clearTimeout(定时器);
			if (控制器.signal.aborted) {
				return { 响应: 纯文本响应('上游响应超时', 408), 是否本地生成: true };
			}
			if (可否重试 && 第几次 < 最大尝试次数) {
				await 等待(重试间隔 * 第几次);
				continue;
			}
			return { 响应: 纯文本响应('无法连接上游服务器', 502), 是否本地生成: true };
		}
	}
	return { 响应: 纯文本响应('无法连接上游服务器', 502), 是否本地生成: true };
}
