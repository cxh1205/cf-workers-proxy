import { describe, it, expect } from 'vitest';
import { 构建上游请求头, 处理响应头, 纯文本响应 } from '../src/headers';
import { 创建配置 } from './测试辅助';

const 代理源 = 'https://proxy.example';
const 配置 = 创建配置({
	PROXY_HOSTNAME: 'example.com',
	PROXY_RESOURCE_DOMAINS: ['cdn.example.com'],
});
const 目标地址 = new URL('https://example.com/path?q=1');

describe('构建上游请求头', () => {
	it('剥离代理相关请求头和所有 cf- 头', () => {
		const 请求 = new Request(代理源 + '/path?q=1', {
			headers: {
				host: 'proxy.example',
				connection: 'keep-alive',
				'keep-alive': 'timeout=5',
				'proxy-connection': 'x',
				te: 'trailers',
				trailer: 'x',
				'transfer-encoding': 'chunked',
				'proxy-authorization': 'Basic x',
				'x-forwarded-for': '1.2.3.4',
				'x-forwarded-proto': 'https',
				'x-forwarded-host': 'proxy.example',
				'x-real-ip': '1.2.3.4',
				'true-client-ip': '1.2.3.4',
				'cdn-loop': 'cloudflare',
				'cf-connecting-ip': '1.2.3.4',
				'cf-ray': 'abc',
				'x-proxy-auth': 'secret',
				'user-agent': 'Mozilla/5.0',
				authorization: 'Bearer upstream-token',
				accept: 'text/html',
			},
		});
		const 结果 = 构建上游请求头(请求, 代理源, 配置, 目标地址, false);
		expect(结果.get('host')).toBe('example.com');
		expect(结果.get('user-agent')).toBe('Mozilla/5.0');
		expect(结果.get('authorization')).toBe('Bearer upstream-token');
		expect(结果.get('accept')).toBe('text/html');
		for (const 名 of [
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
			'cf-connecting-ip',
			'cf-ray',
			'x-proxy-auth',
		]) {
			expect(结果.get(名), 名).toBeNull();
		}
	});

	it('经由 Basic 认证时去掉 Authorization', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Authorization: 'Basic dXNlcjpzZWNyZXQ=' } });
		const 结果 = 构建上游请求头(请求, 代理源, 配置, 目标地址, true);
		expect(结果.get('authorization')).toBeNull();
		expect(结果.get('host')).toBe('example.com');
	});

	it('Host 使用目标地址的主机和端口', () => {
		const 请求 = new Request(代理源 + '/x');
		const 结果 = 构建上游请求头(请求, 代理源, 配置, new URL('https://cdn.example.com:8443/x'), false);
		expect(结果.get('host')).toBe('cdn.example.com:8443');
	});

	it('移除会话 Cookie，保留其他 Cookie；为空时不发送', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Cookie: 'a=1; __proxy_auth=token; b=2' } });
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('cookie')).toBe('a=1; b=2');
		const 仅会话 = new Request(代理源 + '/path', { headers: { Cookie: '__proxy_auth=token' } });
		expect(构建上游请求头(仅会话, 代理源, 配置, 目标地址, false).get('cookie')).toBeNull();
		const 无Cookie = new Request(代理源 + '/path');
		expect(构建上游请求头(无Cookie, 代理源, 配置, 目标地址, false).get('cookie')).toBeNull();
	});

	it('同源 Referer 还原为上游地址', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Referer: 代理源 + '/dir/page?x=1' } });
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('referer')).toBe('https://example.com/dir/page?x=1');
		const 路径形式 = new Request(代理源 + '/path', {
			headers: { Referer: 代理源 + '/https://cdn.example.com/a.png' },
		});
		expect(构建上游请求头(路径形式, 代理源, 配置, 目标地址, false).get('referer')).toBe(
			'https://cdn.example.com/a.png',
		);
	});

	it('同源但无法还原的 Referer 被删除', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Referer: 代理源 + '/https://evil.com/x' } });
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('referer')).toBeNull();
	});

	it('指向其他网站的 Referer 原样保留', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Referer: 'https://search.example/s?q=1' } });
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('referer')).toBe('https://search.example/s?q=1');
	});

	it('同源 Origin 还原后只保留协议和主机', () => {
		const 请求 = new Request(代理源 + '/path', { headers: { Origin: 代理源 } });
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('origin')).toBe('https://example.com');
		const 路径形式 = new Request(代理源 + '/path', { headers: { Origin: 代理源 + '/https://cdn.example.com/x' } });
		expect(构建上游请求头(路径形式, 代理源, 配置, 目标地址, false).get('origin')).toBe('https://cdn.example.com');
	});

	it('同源但无法还原的 Origin 被删除，其他来源原样保留', () => {
		const 无法还原 = new Request(代理源 + '/path', { headers: { Origin: 代理源 + '/https://evil.com' } });
		expect(构建上游请求头(无法还原, 代理源, 配置, 目标地址, false).get('origin')).toBeNull();
		const 外部 = new Request(代理源 + '/path', { headers: { Origin: 'https://other.example' } });
		expect(构建上游请求头(外部, 代理源, 配置, 目标地址, false).get('origin')).toBe('https://other.example');
	});

	it('没有 Origin 时不强行添加', () => {
		const 请求 = new Request(代理源 + '/path');
		expect(构建上游请求头(请求, 代理源, 配置, 目标地址, false).get('origin')).toBeNull();
	});
});

describe('处理响应头', () => {
	it('删除安全相关响应头，保留其他头', () => {
		const 原始 = new Headers({
			'content-type': 'text/html',
			'cache-control': 'max-age=60',
			'content-security-policy': 'default-src self',
			'content-security-policy-report-only': 'x',
			'report-to': 'x',
			'reporting-endpoints': 'x',
			'strict-transport-security': 'max-age=1',
			nel: '{}',
		});
		const 结果 = 处理响应头(原始, true);
		expect(结果.get('content-type')).toBe('text/html');
		expect(结果.get('cache-control')).toBe('max-age=60');
		for (const 名 of [
			'content-security-policy',
			'content-security-policy-report-only',
			'report-to',
			'reporting-endpoints',
			'strict-transport-security',
			'nel',
		]) {
			expect(结果.get(名), 名).toBeNull();
		}
		expect(结果.get('access-control-allow-origin')).toBeNull();
		expect(结果.get('vary')).toBeNull();
	});

	it('HTTPS 访问时保留 Secure，去掉 Domain', () => {
		const 原始 = new Headers();
		原始.append('set-cookie', 'a=1; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax');
		原始.append('set-cookie', 'b=2; Path=/; MAX-AGE=10');
		const 结果 = 处理响应头(原始, true);
		expect(结果.getSetCookie()).toEqual(['a=1; Path=/; Secure; HttpOnly; SameSite=Lax', 'b=2; Path=/; MAX-AGE=10']);
	});

	it('HTTP 访问时去掉 Secure', () => {
		const 原始 = new Headers();
		原始.append('set-cookie', 'a=1; Domain=example.com; Secure; Path=/');
		原始.append('set-cookie', 'b=2; Secure');
		const 结果 = 处理响应头(原始, false);
		expect(结果.getSetCookie()).toEqual(['a=1; Path=/', 'b=2']);
	});
});

describe('纯文本响应', () => {
	it('默认头与自定义状态码', async () => {
		const 响应 = 纯文本响应('hello', 403);
		expect(响应.status).toBe(403);
		expect(响应.headers.get('content-type')).toBe('text/plain; charset=utf-8');
		expect(响应.headers.get('cache-control')).toBe('no-store');
		expect(await 响应.text()).toBe('hello');
	});

	it('支持附加响应头', () => {
		const 响应 = 纯文本响应('x', 405, { Allow: 'GET, POST' });
		expect(响应.headers.get('allow')).toBe('GET, POST');
		expect(响应.headers.get('content-type')).toBe('text/plain; charset=utf-8');
	});
});
