import { describe, it, expect, vi, afterEach } from 'vitest';
import {
	密码相等,
	签发会话令牌,
	校验会话令牌,
	解析Cookie,
	移除会话Cookie,
	提取Basic密码,
	是否超出登录限制,
	记录登录失败,
	生成登录页,
	处理登录请求,
	校验访问权限,
	会话Cookie名,
	会话有效期秒,
} from '../src/auth';

function 编码Basic(文本: string): string {
	const 字节 = new TextEncoder().encode(文本);
	let 二进制 = '';
	for (const 字节值 of 字节) 二进制 += String.fromCharCode(字节值);
	return 'Basic ' + btoa(二进制);
}

afterEach(() => {
	vi.restoreAllMocks();
});

describe('密码比对', () => {
	it('相同与不同', async () => {
		expect(await 密码相等('secret', 'secret')).toBe(true);
		expect(await 密码相等('secret', 'Secret')).toBe(false);
		expect(await 密码相等('', '')).toBe(true);
		expect(await 密码相等('密码', '密码')).toBe(true);
		expect(await 密码相等('密码', '密码1')).toBe(false);
	});
});

describe('会话令牌', () => {
	it('签发后可以校验，格式为 过期时间.签名', async () => {
		const 令牌 = await 签发会话令牌('secret');
		expect(令牌).toMatch(/^\d+\.[A-Za-z0-9_-]+$/);
		expect(await 校验会话令牌(令牌, 'secret')).toBe(true);
	});

	it('修改密码后失效', async () => {
		const 令牌 = await 签发会话令牌('secret');
		expect(await 校验会话令牌(令牌, 'other')).toBe(false);
	});

	it('伪造、缺少分隔点、非数字过期时间均不通过', async () => {
		const 令牌 = await 签发会话令牌('secret');
		const [过期, 签名] = 令牌.split('.');
		expect(await 校验会话令牌(令牌 + 'x', 'secret')).toBe(false);
		expect(await 校验会话令牌('abc.' + 签名, 'secret')).toBe(false);
		expect(await 校验会话令牌('没有分隔点', 'secret')).toBe(false);
		expect(await 校验会话令牌('.' + 签名, 'secret')).toBe(false);
		expect(await 校验会话令牌(过期 + '.', 'secret')).toBe(false);
		expect(await 校验会话令牌(过期 + '.notbase64!!!', 'secret')).toBe(false);
	});

	it('过期后不通过', async () => {
		const 现在 = Date.now();
		const 时间 = vi.spyOn(Date, 'now').mockReturnValue(现在);
		const 令牌 = await 签发会话令牌('secret');
		expect(await 校验会话令牌(令牌, 'secret')).toBe(true);
		时间.mockReturnValue(现在 + (会话有效期秒 + 1) * 1000);
		expect(await 校验会话令牌(令牌, 'secret')).toBe(false);
	});
});

describe('Cookie 处理', () => {
	it('解析 Cookie，同名以第一个为准', () => {
		expect(解析Cookie('a=1; b=2; a=3; c=')).toEqual(new Map([['a', '1'], ['b', '2'], ['c', '']]));
		const 请求 = new Request('https://proxy.example/', { headers: { Cookie: 'x=1; y=2' } });
		expect(解析Cookie(请求).get('y')).toBe('2');
		expect(解析Cookie(new Headers({ cookie: 'z=3' })).get('z')).toBe('3');
		expect(解析Cookie('').size).toBe(0);
	});

	it('移除会话 Cookie', () => {
		expect(移除会话Cookie(`a=1; ${会话Cookie名}=xxx; b=2`)).toBe('a=1; b=2');
		expect(移除会话Cookie(`${会话Cookie名}=xxx`)).toBe('');
		expect(移除会话Cookie(`${会话Cookie名}=a; ${会话Cookie名}=b`)).toBe('');
		expect(移除会话Cookie('a=1')).toBe('a=1');
	});

	it('提取 Basic 密码', () => {
		expect(提取Basic密码(编码Basic('user:pass'))).toBe('pass');
		expect(提取Basic密码(编码Basic('user:中文密码'))).toBe('中文密码');
		expect(提取Basic密码(编码Basic('user:a:b'))).toBe('a:b');
		expect(提取Basic密码(编码Basic('nocolon'))).toBeNull();
		expect(提取Basic密码('Bearer xxx')).toBeNull();
		expect(提取Basic密码('')).toBeNull();
		expect(提取Basic密码(null)).toBeNull();
		expect(提取Basic密码('Basic !!!')).toBeNull();
		expect(提取Basic密码('basic ' + 编码Basic('u:p'))).toBeNull();
	});
});

describe('登录限流', () => {
	it('同一客户端 10 次失败后被限制', () => {
		const 请求 = new Request('https://proxy.example/', { headers: { 'cf-connecting-ip': '10.0.0.1' } });
		expect(是否超出登录限制(请求)).toBe(false);
		for (let i = 0; i < 9; i++) 记录登录失败(请求);
		expect(是否超出登录限制(请求)).toBe(false);
		记录登录失败(请求);
		expect(是否超出登录限制(请求)).toBe(true);
		const 其他 = new Request('https://proxy.example/', { headers: { 'cf-connecting-ip': '10.0.0.2' } });
		expect(是否超出登录限制(其他)).toBe(false);
	});

	it('依次使用 x-real-ip、x-forwarded-for 第一个地址', () => {
		const 请求 = new Request('https://proxy.example/', { headers: { 'x-forwarded-for': '10.1.1.1, 10.1.1.2' } });
		for (let i = 0; i < 10; i++) 记录登录失败(请求);
		expect(是否超出登录限制(请求)).toBe(true);
		const 同客户端 = new Request('https://proxy.example/', { headers: { 'x-forwarded-for': '10.1.1.1, 10.9.9.9' } });
		expect(是否超出登录限制(同客户端)).toBe(true);
		const 不同客户端 = new Request('https://proxy.example/', { headers: { 'x-forwarded-for': '10.1.1.2' } });
		expect(是否超出登录限制(不同客户端)).toBe(false);
	});

	it('限制窗口 10 分钟后解除', () => {
		const 请求 = new Request('https://proxy.example/', { headers: { 'cf-connecting-ip': '10.2.0.1' } });
		const 现在 = Date.now();
		const 时间 = vi.spyOn(Date, 'now').mockReturnValue(现在);
		for (let i = 0; i < 10; i++) 记录登录失败(请求);
		expect(是否超出登录限制(请求)).toBe(true);
		时间.mockReturnValue(现在 + 10 * 60 * 1000 + 1);
		expect(是否超出登录限制(请求)).toBe(false);
	});
});

describe('登录页', () => {
	it('生成登录页并转义内容', async () => {
		const 响应 = 生成登录页('/a?b=1&c="x"<script>', '<img onerror=1>');
		expect(响应.status).toBe(200);
		expect(响应.headers.get('content-type')).toBe('text/html; charset=utf-8');
		expect(响应.headers.get('cache-control')).toBe('no-store');
		const html = await 响应.text();
		expect(html).toContain('<link rel="icon" href="data:,">');
		expect(html).toContain('action="/__proxy/login"');
		expect(html).toContain('method="POST"');
		expect(html).toContain('&lt;img onerror=1&gt;');
		expect(html).toContain('value="/a?b=1&amp;c=&quot;x&quot;&lt;script&gt;"');
		expect(html).not.toContain('<img onerror=1>');
	});

	it('不安全的跳转目标改为 /', async () => {
		for (const 目标 of ['//evil.com', '/\\evil.com', 'https://evil.com', '']) {
			const html = await 生成登录页(目标).text();
			expect(html).toContain('name="next" value="/"');
		}
	});

	it('可指定状态码', () => {
		expect(生成登录页('/', '错误', 401).status).toBe(401);
	});
});

describe('处理登录请求', () => {
	it('GET 返回登录页', async () => {
		const url = new URL('https://proxy.example/__proxy/login?next=/foo');
		const 响应 = await 处理登录请求(new Request(url), url, 'secret');
		expect(响应.status).toBe(200);
		const html = await 响应.text();
		expect(html).toContain('name="next" value="/foo"');
	});

	it('POST 正确密码返回 302 并下发会话 Cookie', async () => {
		const url = new URL('https://proxy.example/__proxy/login');
		const 表单 = new FormData();
		表单.set('password', 'secret');
		表单.set('next', '/user/repo?x=1');
		const 响应 = await 处理登录请求(new Request(url, { method: 'POST', body: 表单 }), url, 'secret');
		expect(响应.status).toBe(302);
		expect(响应.headers.get('location')).toBe('/user/repo?x=1');
		const Cookie = 响应.headers.get('set-cookie') ?? '';
		expect(Cookie).toContain(`${会话Cookie名}=`);
		expect(Cookie).toContain('Path=/');
		expect(Cookie).toContain('HttpOnly');
		expect(Cookie).toContain('SameSite=Lax');
		expect(Cookie).toContain(`Max-Age=${会话有效期秒}`);
		expect(Cookie).toContain('Secure');
	});

	it('HTTP 访问时不加 Secure', async () => {
		const url = new URL('http://proxy.example/__proxy/login');
		const 表单 = new FormData();
		表单.set('password', 'secret');
		表单.set('next', '/');
		const 响应 = await 处理登录请求(new Request(url, { method: 'POST', body: 表单 }), url, 'secret');
		expect(响应.status).toBe(302);
		expect(响应.headers.get('set-cookie')).not.toContain('Secure');
	});

	it('POST 错误密码返回 401 并记录失败', async () => {
		const url = new URL('https://proxy.example/__proxy/login');
		const 头 = { 'cf-connecting-ip': '10.3.0.1' };
		const 表单 = new FormData();
		表单.set('password', 'wrong');
		表单.set('next', '/x');
		const 请求 = new Request(url, { method: 'POST', body: 表单, headers: 头 });
		const 响应 = await 处理登录请求(请求, url, 'secret');
		expect(响应.status).toBe(401);
		const html = await 响应.text();
		expect(html).toContain('密码错误，请重试');
		for (let i = 0; i < 9; i++) 记录登录失败(请求);
		const 被限制 = await 处理登录请求(请求, url, 'secret');
		expect(被限制.status).toBe(429);
		expect(await 被限制.text()).toContain('尝试次数过多，请稍后再试');
	});

	it('不安全的 next 被改为 /', async () => {
		const url = new URL('https://proxy.example/__proxy/login');
		for (const next of ['//evil.com', '/\\evil.com', 'https://evil.com']) {
			const 表单 = new FormData();
			表单.set('password', 'secret');
			表单.set('next', next);
			const 响应 = await 处理登录请求(new Request(url, { method: 'POST', body: 表单 }), url, 'secret');
			expect(响应.headers.get('location')).toBe('/');
		}
	});

	it('表单解析失败返回 401', async () => {
		const url = new URL('https://proxy.example/__proxy/login');
		const 请求 = new Request(url, {
			method: 'POST',
			body: 'not-a-form',
			headers: { 'content-type': 'multipart/form-data; boundary=----x', 'cf-connecting-ip': '10.3.0.2' },
		});
		const 响应 = await 处理登录请求(请求, url, 'secret');
		expect(响应.status).toBe(401);
	});
});

describe('校验访问权限', () => {
	const url = new URL('https://proxy.example/some/path?q=1');

	it('X-Proxy-Auth 请求头通过，且不是 Basic', async () => {
		const 请求 = new Request(url, { headers: { 'X-Proxy-Auth': 'secret' } });
		expect(await 校验访问权限(请求, url, 'secret')).toEqual({ 通过: true, 是否经由Basic认证: false });
	});

	it('错误的 X-Proxy-Auth 不通过', async () => {
		const 请求 = new Request(url, { headers: { 'X-Proxy-Auth': 'wrong' } });
		const 结果 = await 校验访问权限(请求, url, 'secret');
		expect(结果.通过).toBe(false);
		if (!结果.通过) {
			expect(结果.响应.status).toBe(401);
			expect(结果.响应.headers.get('www-authenticate')).toBe('Basic realm="cf-workers-proxy"');
			expect(await 结果.响应.text()).toContain('X-Proxy-Auth');
		}
	});

	it('Basic 认证通过，并标记为经由 Basic', async () => {
		const 请求 = new Request(url, { headers: { Authorization: 编码Basic('anyone:secret') } });
		expect(await 校验访问权限(请求, url, 'secret')).toEqual({ 通过: true, 是否经由Basic认证: true });
	});

	it('有效会话 Cookie 通过', async () => {
		const 令牌 = await 签发会话令牌('secret');
		const 请求 = new Request(url, { headers: { Cookie: `a=1; ${会话Cookie名}=${令牌}` } });
		expect(await 校验访问权限(请求, url, 'secret')).toEqual({ 通过: true, 是否经由Basic认证: false });
	});

	it('无效会话 Cookie 不通过', async () => {
		const 请求 = new Request(url, { headers: { Cookie: `${会话Cookie名}=bad` } });
		expect((await 校验访问权限(请求, url, 'secret')).通过).toBe(false);
	});

	it('浏览器页面导航返回登录页并带上原地址', async () => {
		const 请求 = new Request(url, { headers: { 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' } });
		const 结果 = await 校验访问权限(请求, url, 'secret');
		expect(结果.通过).toBe(false);
		if (!结果.通过) {
			expect(结果.响应.status).toBe(200);
			const html = await 结果.响应.text();
			expect(html).toContain('value="/some/path?q=1"');
		}
	});

	it('iframe 导航也返回登录页', async () => {
		const 请求 = new Request(url, { headers: { 'sec-fetch-dest': 'iframe' } });
		const 结果 = await 校验访问权限(请求, url, 'secret');
		expect(结果.通过).toBe(false);
		if (!结果.通过) expect(结果.响应.status).toBe(200);
	});

	it('非导航请求返回 401 纯文本', async () => {
		const 请求 = new Request(url, { headers: { 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' } });
		const 结果 = await 校验访问权限(请求, url, 'secret');
		expect(结果.通过).toBe(false);
		if (!结果.通过) {
			expect(结果.响应.status).toBe(401);
			expect(结果.响应.headers.get('www-authenticate')).toBeNull();
			expect(结果.响应.headers.get('content-type')).toBe('text/plain; charset=utf-8');
		}
	});
});
