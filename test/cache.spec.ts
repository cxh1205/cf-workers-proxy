import { describe, it, expect, afterEach } from 'vitest';
import {
	获取默认缓存,
	判定能否缓存,
	生成缓存键,
	生成待缓存响应,
	还原缓存响应,
} from '../src/cache';
import { 创建配置, 安装内存缓存 } from './测试辅助';

let 还原: (() => void) | null = null;
afterEach(() => {
	if (还原) {
		还原();
		还原 = null;
	}
});

function 响应(覆盖: { status?: number; headers?: Record<string, string>; body?: string } = {}) {
	return new Response(覆盖.body ?? 'body', { status: 覆盖.status ?? 200, headers: 覆盖.headers ?? {} });
}

describe('判定能否缓存', () => {
	it('携带敏感头不能缓存', () => {
		const 结果 = 判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60' } }), '/a.js', true);
		expect(结果.可缓存).toBe(false);
		expect(结果.存活秒数).toBe(0);
	});

	it('状态码不是 200 不能缓存', () => {
		expect(判定能否缓存(响应({ status: 404, headers: { 'cache-control': 'max-age=60' } }), '/a.js', false).可缓存).toBe(false);
		expect(判定能否缓存(响应({ status: 302, headers: { 'cache-control': 'max-age=60' } }), '/a.js', false).可缓存).toBe(false);
	});

	it('带 Set-Cookie 不能缓存', () => {
		const 带Cookie = 响应({ headers: { 'cache-control': 'max-age=60', 'set-cookie': 'a=1' } });
		expect(判定能否缓存(带Cookie, '/a.js', false).可缓存).toBe(false);
	});

	it('private、no-store、no-cache 不能缓存', () => {
		for (const 值 of ['private', 'no-store', 'no-cache', 'max-age=60, private', 'public, no-cache, max-age=60', 'NO-STORE']) {
			const 结果 = 判定能否缓存(响应({ headers: { 'cache-control': 值 } }), '/a.js', false);
			expect(结果.可缓存, 值).toBe(false);
		}
	});

	it('Vary 中出现 Accept-Encoding 以外的头不能缓存', () => {
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60', vary: 'Accept-Encoding' } }), '/a.js', false).可缓存).toBe(true);
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60', vary: 'accept-encoding, Origin' } }), '/a.js', false).可缓存).toBe(false);
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60', vary: '*' } }), '/a.js', false).可缓存).toBe(false);
	});

	it('存活时间取 s-maxage 优先于 max-age', () => {
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60, s-maxage=120' } }), '/x', false)).toEqual({
			可缓存: true,
			存活秒数: 120,
		});
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=60' } }), '/x', false)).toEqual({
			可缓存: true,
			存活秒数: 60,
		});
	});

	it('存活时间上限为 7 天', () => {
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=99999999' } }), '/x', false)).toEqual({
			可缓存: true,
			存活秒数: 7 * 24 * 60 * 60,
		});
	});

	it('max-age=0 时不缓存', () => {
		expect(判定能否缓存(响应({ headers: { 'cache-control': 'max-age=0' } }), '/x', false).可缓存).toBe(false);
	});

	it('没有 Cache-Control 时静态资源缓存 5 分钟，其他不缓存', () => {
		for (const 路径 of ['/a.js', '/a.CSS', '/img/a.png', '/font.woff2', '/video.mp4', '/a.zip', '/a.apk']) {
			expect(判定能否缓存(响应(), 路径, false), 路径).toEqual({ 可缓存: true, 存活秒数: 300 });
		}
		for (const 路径 of ['/', '/page', '/page.html', '/api/data', '/a.json', '/noext']) {
			expect(判定能否缓存(响应(), 路径, false).可缓存, 路径).toBe(false);
		}
	});
});

describe('缓存键与缓存读写', () => {
	it('缓存键包含编码后的目标地址和代理源', async () => {
		const 键 = 生成缓存键(new URL('https://example.com/a b?x=1'), 'https://proxy.example');
		expect(键.url).toBe(
			'https://cache.internal/' + encodeURIComponent('https://example.com/a%20b?x=1') + '?origin=' + encodeURIComponent('https://proxy.example'),
		);
	});

	it('配置变化时缓存键随之变化', () => {
		const 甲 = 生成缓存键('https://example.com/x', 'https://proxy.example', 创建配置());
		const 乙 = 生成缓存键('https://example.com/x', 'https://proxy.example', 创建配置({ PROXY_RESOURCE_DOMAINS: ['a.example.com'] }));
		const 丙 = 生成缓存键('https://example.com/x', 'https://proxy.example', 创建配置({ PROXY_INJECT_CLIENT_SCRIPT: false }));
		const 丁 = 生成缓存键('https://example.com/x', 'https://proxy.example', 创建配置({ PROXY_INJECT_WORKER_SCRIPT: true }));
		expect(甲.url).not.toBe(乙.url);
		expect(甲.url).not.toBe(丙.url);
		expect(甲.url).not.toBe(丁.url);
	});
	it('生成待缓存响应并还原', async () => {
		const 原头 = new Headers({ 'content-type': 'text/html', 'cache-control': 'max-age=60' });
		const 待缓存 = 生成待缓存响应('content', 原头, 120);
		expect(待缓存.headers.get('cache-control')).toBe('public, max-age=120');
		expect(待缓存.headers.get('x-proxy-original-cache-control')).toBe('max-age=60');
		expect(待缓存.headers.get('content-type')).toBe('text/html');
		expect(await 待缓存.clone().text()).toBe('content');

		const 还原后 = 还原缓存响应(待缓存);
		expect(还原后.headers.get('cache-control')).toBe('max-age=60');
		expect(还原后.headers.get('x-proxy-original-cache-control')).toBeNull();
		expect(还原后.headers.get('content-type')).toBe('text/html');
		expect(await 还原后.text()).toBe('content');
		// 原头不被修改
		expect(原头.get('cache-control')).toBe('max-age=60');
	});

	it('原来没有 Cache-Control 时还原后删除', () => {
		const 待缓存 = 生成待缓存响应('x', new Headers({ 'content-type': 'text/css' }), 300);
		expect(待缓存.headers.get('cache-control')).toBe('public, max-age=300');
		const 还原后 = 还原缓存响应(待缓存);
		expect(还原后.headers.get('cache-control')).toBeNull();
		expect(还原后.headers.get('x-proxy-original-cache-control')).toBeNull();
	});

	it('获取默认缓存与安装内存缓存', async () => {
		const 安装 = 安装内存缓存();
		还原 = 安装.恢复;
		const 缓存 = 获取默认缓存();
		expect(缓存).not.toBeNull();
		const 键 = 生成缓存键('https://example.com/x', 'https://proxy.example');
		await 缓存!.put(键, new Response('cached'));
		const 命中 = await 缓存!.match(键);
		expect(await 命中!.text()).toBe('cached');
		expect(安装.键列表().length).toBe(1);
	});
});
