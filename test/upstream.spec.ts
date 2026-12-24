import { describe, it, expect, afterEach } from 'vitest';
import { 请求上游 } from '../src/upstream';
import { 安装上游模拟 } from './测试辅助';

let 还原: (() => void) | null = null;

afterEach(() => {
	if (还原) {
		还原();
		还原 = null;
	}
});

function 基础选项(覆盖: Record<string, unknown> = {}) {
	return {
		目标地址: new URL('https://example.com/x'),
		方法: 'GET',
		请求头: new Headers({ accept: 'text/html' }),
		请求体: null as BodyInit | null,
		超时秒数: 5,
		最大尝试次数: 3,
		重试间隔毫秒: 0,
		...覆盖,
	};
}

describe('请求上游', () => {
	it('成功时返回上游响应', async () => {
		const 模拟 = 安装上游模拟((信息) => new Response('body-' + 信息.headers.get('accept'), { status: 200 }));
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(结果.是否本地生成).toBe(false);
		expect(结果.响应.status).toBe(200);
		expect(await 结果.响应.text()).toBe('body-text/html');
		expect(模拟.记录[0].url).toBe('https://example.com/x');
		expect(模拟.记录[0].method).toBe('GET');
	});

	it('GET 遇到 5xx 会重试', async () => {
		const 模拟 = 安装上游模拟((信息, 序号) => {
			if (序号 < 3) return new Response('err', { status: 500 });
			return new Response('ok', { status: 200 });
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(模拟.调用次数()).toBe(3);
		expect(结果.是否本地生成).toBe(false);
		expect(结果.响应.status).toBe(200);
	});

	it('429 也会重试', async () => {
		const 模拟 = 安装上游模拟((信息, 序号) => {
			if (序号 === 1) return new Response('slow', { status: 429 });
			return new Response('ok', { status: 200 });
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(模拟.调用次数()).toBe(2);
		expect(结果.响应.status).toBe(200);
	});

	it('4xx 不重试', async () => {
		const 模拟 = 安装上游模拟(() => new Response('nope', { status: 404 }));
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(模拟.调用次数()).toBe(1);
		expect(结果.响应.status).toBe(404);
		expect(结果.是否本地生成).toBe(false);
	});

	it('HEAD、OPTIONS 也属于可重试方法', async () => {
		for (const 方法 of ['HEAD', 'OPTIONS']) {
			const 模拟 = 安装上游模拟((信息, 序号) => {
				if (序号 === 1) return new Response(null, { status: 502 });
				return new Response(null, { status: 200 });
			});
			还原 = 模拟.恢复;
			const 结果 = await 请求上游(基础选项({ 方法 }));
			expect(模拟.调用次数(), 方法).toBe(2);
			expect(结果.响应.status).toBe(200);
			模拟.恢复();
			还原 = null;
		}
	});

	it('带请求体的请求不重试', async () => {
		const 模拟 = 安装上游模拟(() => new Response('err', { status: 500 }));
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项({ 方法: 'POST', 请求体: 'hello' }));
		expect(模拟.调用次数()).toBe(1);
		expect(结果.响应.status).toBe(500);
	});

	it('GET 不带请求体时可以重试', async () => {
		const 模拟 = 安装上游模拟((信息, 序号) => {
			if (序号 === 1) return new Response('err', { status: 503 });
			return new Response('ok', { status: 200 });
		});
		还原 = 模拟.恢复;
		await 请求上游(基础选项({ 请求体: undefined }));
		expect(模拟.调用次数()).toBe(2);
	});

	it('网络错误会重试，重试后成功则正常返回', async () => {
		const 模拟 = 安装上游模拟((信息, 序号) => {
			if (序号 === 1) throw new TypeError('network down');
			return new Response('ok', { status: 200 });
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(模拟.调用次数()).toBe(2);
		expect(结果.响应.status).toBe(200);
	});

	it('网络错误重试用尽返回 502', async () => {
		const 模拟 = 安装上游模拟(() => {
			throw new TypeError('network down');
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项());
		expect(模拟.调用次数()).toBe(3);
		expect(结果.是否本地生成).toBe(true);
		expect(结果.响应.status).toBe(502);
		expect(await 结果.响应.text()).toBe('无法连接上游服务器');
	});

	it('POST 网络错误不重试直接返回 502', async () => {
		const 模拟 = 安装上游模拟(() => {
			throw new TypeError('network down');
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项({ 方法: 'POST', 请求体: 'body' }));
		expect(模拟.调用次数()).toBe(1);
		expect(结果.是否本地生成).toBe(true);
		expect(结果.响应.status).toBe(502);
	});

	it('超时返回 408', async () => {
		const 模拟 = 安装上游模拟((信息) => {
			return new Promise<Response>((_, 拒绝) => {
				const signal = 信息.signal;
				if (signal) {
					signal.addEventListener('abort', () => 拒绝(new DOMException('The operation was aborted.', 'AbortError')));
				}
			});
		});
		还原 = 模拟.恢复;
		const 结果 = await 请求上游(基础选项({ 超时秒数: 0.02, 最大尝试次数: 3 }));
		expect(结果.是否本地生成).toBe(true);
		expect(结果.响应.status).toBe(408);
		expect(await 结果.响应.text()).toBe('上游响应超时');
		expect(模拟.调用次数()).toBe(1);
	});

	it('传入 fetch 的选项固定 redirect manual', async () => {
		let 捕获初始化: RequestInit | undefined;
		const 原fetch = globalThis.fetch;
		globalThis.fetch = (async (_输入: RequestInfo | URL, 初始化?: RequestInit) => {
			捕获初始化 = 初始化;
			return new Response('ok', { status: 200 });
		}) as unknown as typeof fetch;
		还原 = () => {
			globalThis.fetch = 原fetch;
		};
		await 请求上游(基础选项());
		expect(捕获初始化?.redirect).toBe('manual');
		expect((捕获初始化 as { cf?: { http3?: boolean } })?.cf?.http3).toBe(true);
	});
});
