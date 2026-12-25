import { describe, it, expect, afterEach } from 'vitest';
import worker, { 校验请求 } from '../src/index';
import { 创建环境, 创建执行上下文, 安装上游模拟, 安装内存缓存, 拼接字节, type 上游处理函数 } from './测试辅助';

let 还原上游: (() => void) | null = null;
let 还原缓存: (() => void) | null = null;

afterEach(() => {
	if (还原上游) {
		还原上游();
		还原上游 = null;
	}
	if (还原缓存) {
		还原缓存();
		还原缓存 = null;
	}
});

function 安装上游(处理?: 上游处理函数) {
	const 模拟 = 安装上游模拟(处理);
	还原上游 = 模拟.恢复;
	return 模拟;
}

async function 发请求(路径: string, env: Record<string, unknown> = 创建环境(), 初始化?: RequestInit) {
	const 上下文 = 创建执行上下文();
	const 响应 = await worker.fetch(new Request('https://proxy.example' + 路径, 初始化), env, 上下文);
	await 上下文.等待后台完成();
	return 响应;
}

describe('请求校验', () => {
	function 伪造(方法: string, url: string) {
		return { method: 方法, url } as Request;
	}

	it('方法不允许返回 405 并带 Allow', async () => {
		const 响应 = 校验请求(伪造('TRACE', 'https://proxy.example/'))!;
		expect(响应.status).toBe(405);
		expect(响应.headers.get('allow')).toBe('GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
		for (const 方法 of ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) {
			expect(校验请求(伪造(方法, 'https://proxy.example/a')), 方法).toBeNull();
		}
	});

	it('路径过长返回 414', () => {
		const 响应 = 校验请求(伪造('GET', 'https://proxy.example/' + 'a'.repeat(4096)))!;
		expect(响应.status).toBe(414);
		expect(校验请求(伪造('GET', 'https://proxy.example/' + 'a'.repeat(4095)))).toBeNull();
	});

	it('控制字符返回 400', () => {
		const 响应 = 校验请求(伪造('GET', 'https://proxy.example/a\tb'))!;
		expect(响应.status).toBe(400);
		expect(校验请求(伪造('GET', 'https://proxy.example/a\u0001b'))!.status).toBe(400);
	});

	it('包含 .. 片段返回 400，其他包含点号的路径允许', () => {
		for (const 路径 of ['/a/../b', '/..', '/..', '/a/..', '/a\\..\\b']) {
			expect(校验请求(伪造('GET', 'https://proxy.example' + 路径))!.status, 路径).toBe(400);
		}
		for (const 路径 of ['/a..b', '/...', '/a/.b', '/a/b.c', '/a/..b']) {
			expect(校验请求(伪造('GET', 'https://proxy.example' + 路径)), 路径).toBeNull();
		}
	});
});

describe('入口请求处理', () => {
	it('配置错误返回 500 代理配置错误', async () => {
		const 响应 = await 发请求('/', {});
		expect(响应.status).toBe(500);
		expect(await 响应.text()).toBe('代理配置错误');
	});

	it('微信验证文件在鉴权之前返回', async () => {
		const env = 创建环境({
			PASSWORD: 'pw',
			WECHAT_CHECK_FILE_NAME: 'verify.txt',
			WECHAT_CHECK_FILE_CONTENT: 'verify-content',
			WECHAT_CHECK_FILE_MODIFY_TIME: 'Wed, 01 Jan 2025 00:00:00 GMT',
		});
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/verify.txt', env);
		expect(响应.status).toBe(200);
		expect(await 响应.text()).toBe('verify-content');
		expect(响应.headers.get('content-type')).toBe('text/plain; charset=utf-8');
		expect(响应.headers.get('cache-control')).toBe('max-age=0');
		expect(响应.headers.get('server')).toBe('nginx/1.27.5');
		expect(响应.headers.get('last-modified')).toBe('Wed, 01 Jan 2025 00:00:00 GMT');
		expect(响应.headers.get('connection')).toBe('keep-alive');
		expect(响应.headers.get('date')).toBeTruthy();
		expect(模拟.调用次数()).toBe(0);
	});
});

describe('鉴权', () => {
	const env = 创建环境({ PASSWORD: 'pw' });

	it('浏览器导航未登录返回登录页', async () => {
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/user/repo?x=1', env, {
			headers: { 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'cf-connecting-ip': '1.1.0.1' },
		});
		expect(响应.status).toBe(200);
		const html = await 响应.text();
		expect(html).toContain('访问验证');
		expect(html).toContain('value="/user/repo?x=1"');
		expect(模拟.调用次数()).toBe(0);
	});

	it('X-Proxy-Auth 通过且不转发给上游', async () => {
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/user/repo', env, {
			headers: { 'X-Proxy-Auth': 'pw', 'user-agent': 'Mozilla/5.0' },
		});
		expect(响应.status).toBe(200);
		expect(模拟.调用次数()).toBe(1);
		expect(模拟.记录[0].url).toBe('https://example.com/user/repo');
		expect(模拟.记录[0].headers.get('x-proxy-auth')).toBeNull();
		expect(模拟.记录[0].headers.get('host')).toBe('example.com');
		expect(模拟.记录[0].headers.get('user-agent')).toBe('Mozilla/5.0');
	});

	it('X-Proxy-Auth 错误返回 401', async () => {
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/user/repo', env, { headers: { 'X-Proxy-Auth': 'bad', 'cf-connecting-ip': '1.1.0.2' } });
		expect(响应.status).toBe(401);
		expect(响应.headers.get('www-authenticate')).toBe('Basic realm="cf-workers-proxy"');
		expect(模拟.调用次数()).toBe(0);
	});

	it('git 和 curl 的 User-Agent 不再绕过鉴权', async () => {
		const 模拟 = 安装上游();
		for (const ua of ['git/2.40.0', 'curl/8.0']) {
			const 响应 = await 发请求('/user/repo', env, { headers: { 'user-agent': ua, 'cf-connecting-ip': '1.1.0.3' } });
			expect(响应.status, ua).toBe(401);
		}
		expect(模拟.调用次数()).toBe(0);
	});

	it('Basic 认证通过，凭据不转发给上游', async () => {
		const 模拟 = 安装上游();
		const 凭据 = btoa('user:pw');
		const 响应 = await 发请求('/user/repo', env, { headers: { Authorization: 'Basic ' + 凭据 } });
		expect(响应.status).toBe(200);
		expect(模拟.记录[0].headers.get('authorization')).toBeNull();
	});

	it('登录、下发 Cookie、凭 Cookie 访问', async () => {
		const 模拟 = 安装上游();
		const 登录响应 = await 发请求('/__proxy/login', env, {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded' },
			body: 'password=pw&next=%2Fuser%2Frepo%3Fx%3D1',
		});
		expect(登录响应.status).toBe(302);
		expect(登录响应.headers.get('location')).toBe('/user/repo?x=1');
		const Cookie = 登录响应.headers.get('set-cookie') ?? '';
		expect(Cookie).toContain('__proxy_auth=');
		expect(Cookie).toContain('HttpOnly');
		expect(Cookie).toContain('Secure');

		const 会话值 = Cookie.split(';')[0];
		const 响应 = await 发请求('/user/repo?x=1', env, { headers: { Cookie: 会话值 + '; theme=dark' } });
		expect(响应.status).toBe(200);
		expect(模拟.调用次数()).toBe(1);
		expect(模拟.记录[0].headers.get('cookie')).toBe('theme=dark');
	});

	it('登录密码错误返回 401', async () => {
		const 响应 = await 发请求('/__proxy/login', env, {
			method: 'POST',
			headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '1.1.0.4' },
			body: 'password=wrong&next=%2F',
		});
		expect(响应.status).toBe(401);
		expect(await 响应.text()).toContain('密码错误，请重试');
	});
});

describe('目标地址与请求校验', () => {
	it('路径前缀形式访问允许的资源域名', async () => {
		const env = 创建环境({ PROXY_RESOURCE_DOMAINS: ['cdn.example.com'] });
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/https://cdn.example.com/a.png?v=1', env);
		expect(响应.status).toBe(200);
		expect(模拟.记录[0].url).toBe('https://cdn.example.com/a.png?v=1');
		expect(模拟.记录[0].headers.get('host')).toBe('cdn.example.com');
	});

	it('不在白名单中的目标返回 403', async () => {
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/https://evil.com/x');
		expect(响应.status).toBe(403);
		expect(await 响应.text()).toBe('目标地址不在允许代理的范围内');
		expect(模拟.调用次数()).toBe(0);
	});

	it('方法不允许返回 405', async () => {
		const 模拟 = 安装上游();
		const 响应 = await 发请求('/x', 创建环境(), { method: 'TRACE' });
		expect(响应.status).toBe(405);
		expect(响应.headers.get('allow')).toContain('GET');
		expect(模拟.调用次数()).toBe(0);
	});

	it('上游收到的 Origin 和 Referer 是上游地址', async () => {
		const 模拟 = 安装上游();
		await 发请求('/user/repo?x=1', 创建环境(), {
			headers: { Origin: 'https://proxy.example', Referer: 'https://proxy.example/user/list?page=2' },
		});
		expect(模拟.记录[0].headers.get('origin')).toBe('https://example.com');
		expect(模拟.记录[0].headers.get('referer')).toBe('https://example.com/user/list?page=2');
	});
});

describe('重定向改写', () => {
	it('Location 指向主站时改写为根路径形式', async () => {
		安装上游(() => new Response(null, { status: 302, headers: { Location: 'https://example.com/new?x=1' } }));
		const 响应 = await 发请求('/old');
		expect(响应.status).toBe(302);
		expect(响应.headers.get('location')).toBe('https://proxy.example/new?x=1');
		expect(await 响应.text()).toBe('');
	});

	it('Location 指向资源域名时改写为路径前缀形式', async () => {
		安装上游(() => new Response(null, { status: 301, headers: { Location: 'https://cdn.example.com/file' } }));
		const 响应 = await 发请求('/old', 创建环境({ PROXY_RESOURCE_DOMAINS: ['cdn.example.com'] }));
		expect(响应.headers.get('location')).toBe('https://proxy.example/https://cdn.example.com/file');
	});

	it('相对 Location 按目标地址解析', async () => {
		安装上游(() => new Response(null, { status: 302, headers: { Location: '/login' } }));
		const 响应 = await 发请求('/dir/page');
		expect(响应.headers.get('location')).toBe('https://proxy.example/login');
	});

	it('外部 Location 保持原值', async () => {
		安装上游(() => new Response(null, { status: 302, headers: { Location: 'https://other.com/x' } }));
		const 响应 = await 发请求('/old');
		expect(响应.headers.get('location')).toBe('https://other.com/x');
	});

	it('重定向响应保留 Set-Cookie 并去掉 Domain', async () => {
		安装上游(
			() =>
				new Response(null, {
					status: 302,
					headers: {
						Location: 'https://example.com/new',
						'Set-Cookie': 'a=1; Domain=example.com; Path=/; Secure',
					},
				}),
		);
		const 响应 = await 发请求('/old');
		expect(响应.headers.get('set-cookie')).toBe('a=1; Path=/; Secure');
	});
});

describe('响应体改写', () => {
	it('HTML 改写属性并注入脚本，正文不改写', async () => {
		const html = '<html><head><title>t</title></head><body><a href="https://example.com/a">https://example.com/a</a></body></html>';
		安装上游(() => new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } }));
		const 响应 = await 发请求('/');
		const 文本 = await 响应.text();
		expect(文本).toContain('href="https://proxy.example/a"');
		expect(文本).toContain('>https://example.com/a</a>');
		expect(文本).toContain('<script data-proxy-inject>');
		expect(响应.headers.get('content-type')).toBe('text/html; charset=utf-8');
	});

	it('关闭注入开关时不注入脚本', async () => {
		const html = '<html><head></head><body><a href="https://example.com/a">x</a></body></html>';
		安装上游(() => new Response(html, { status: 200, headers: { 'content-type': 'text/html' } }));
		const 响应 = await 发请求('/', 创建环境({ PROXY_INJECT_CLIENT_SCRIPT: 'false' }));
		const 文本 = await 响应.text();
		expect(文本).not.toContain('data-proxy-inject');
		expect(文本).toContain('href="https://proxy.example/a"');
	});

	it('xhtml 页面改写但按配置注入脚本', async () => {
		const html = '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><a href="https://example.com/a">x</a></body></html>';
		安装上游(() => new Response(html, { status: 200, headers: { 'content-type': 'application/xhtml+xml' } }));
		const 响应 = await 发请求('/');
		const 文本 = await 响应.text();
		expect(文本).toContain('href="https://proxy.example/a"');
		// 注入条件要求基础类型是 text/html
		expect(文本).not.toContain('data-proxy-inject');
	});

	it('开启 WORKER 脚本注入时向 JS 响应开头注入客户端脚本', async () => {
		安装上游(() => new Response('var a = "https://example.com/x";', { status: 200, headers: { 'content-type': 'text/javascript; charset=utf-8' } }));
		const 开启 = await (await 发请求('/a.js', 创建环境({ PROXY_INJECT_WORKER_SCRIPT: 'true' }))).text();
		expect(开启).toContain('__proxyClientInstalled');
		expect(开启).toContain('var a = "https://proxy.example/x";');
		const 关闭 = await (await 发请求('/a.js', 创建环境({ PROXY_INJECT_WORKER_SCRIPT: 'false' }))).text();
		expect(关闭).not.toContain('__proxyClientInstalled');
	});

	it('JS、CSS、SVG 整体改写，text/plain 不改写', async () => {
		const 资源环境 = 创建环境({ PROXY_RESOURCE_DOMAINS: ['cdn.example.com'] });
		安装上游(
			() =>
				new Response('var a = "https://example.com/x"; // https://cdn.example.com/y', {
					status: 200,
					headers: { 'content-type': 'application/javascript; charset=utf-8' },
				}),
		);
		const js = await (await 发请求('/a.js', 资源环境)).text();
		expect(js).toContain('https://proxy.example/x');
		expect(js).toContain('https://proxy.example/https://cdn.example.com/y');

		安装上游(() => new Response('a{background:url(https://cdn.example.com/a.png)}', { headers: { 'content-type': 'text/css' } }));
		expect(await (await 发请求('/a.css', 资源环境)).text()).toBe('a{background:url(https://proxy.example/https://cdn.example.com/a.png)}');

		安装上游(() => new Response('<svg><image href="https://cdn.example.com/a.png"/></svg>', { headers: { 'content-type': 'image/svg+xml' } }));
		expect(await (await 发请求('/a.svg', 资源环境)).text()).toContain('https://proxy.example/https://cdn.example.com/a.png');

		安装上游(() => new Response('see https://example.com/x', { headers: { 'content-type': 'text/plain' } }));
		const plain = await 发请求('/a.txt');
		expect(await plain.text()).toBe('see https://example.com/x');
	});

	it('JSON 默认不改写，开启开关后改写', async () => {
		const body = '{"url":"https://example.com/a","cdn":"https:\\/\\/cdn.example.com\\/b"}';
		安装上游(() => new Response(body, { headers: { 'content-type': 'application/json' } }));
		const 默认 = await 发请求('/api');
		expect(await 默认.text()).toBe(body);
		expect(默认.headers.get('content-type')).toBe('application/json');

		const 模拟 = 安装上游(() => new Response(body, { headers: { 'content-type': 'application/json' } }));
		const 开启 = await 发请求('/api', 创建环境({ PROXY_REWRITE_JSON: 'true', PROXY_RESOURCE_DOMAINS: ['cdn.example.com'] }));
		const 文本 = await 开启.text();
		expect(文本).toContain('https://proxy.example/a');
		expect(文本).toContain('https:\\/\\/proxy.example\\/https:\\/\\/cdn.example.com\\/b');
		expect(开启.headers.get('content-type')).toBe('application/json; charset=utf-8');
		expect(模拟.调用次数()).toBe(1);
	});

	it('PROXY_REWRITE_DATA_BLOCKS 控制数据块改写', async () => {
		const html = '<html><head><script type="application/json">{"u":"https://example.com/x"}</script></head><body></body></html>';
		安装上游(() => new Response(html, { headers: { 'content-type': 'text/html' } }));
		const 默认 = await (await 发请求('/')).text();
		expect(默认).toContain('{"u":"https://example.com/x"}');

		安装上游(() => new Response(html, { headers: { 'content-type': 'text/html' } }));
		const 开启 = await (await 发请求('/', 创建环境({ PROXY_REWRITE_DATA_BLOCKS: 'true' }))).text();
		expect(开启).toContain('{"u":"https://proxy.example/x"}');
	});

	it('附件、git 请求、206 响应原样透传', async () => {
		const html = '<a href="https://example.com/a">x</a>';
		const 附件模拟 = 安装上游(
			() => new Response(html, { headers: { 'content-type': 'text/html', 'content-disposition': 'attachment; filename="a.html"' } }),
		);
		expect(await (await 发请求('/download')).text()).toBe(html);
		expect(附件模拟.调用次数()).toBe(1);
		附件模拟.恢复();

		const git模拟 = 安装上游(() => new Response(html, { headers: { 'content-type': 'text/html' } }));
		expect(await (await 发请求('/repo', 创建环境(), { headers: { 'Git-Protocol': 'version=2' } })).text()).toBe(html);
		还原上游 = git模拟.恢复;

		const ua模拟 = 安装上游(() => new Response(html, { headers: { 'content-type': 'text/html' } }));
		expect(await (await 发请求('/repo', 创建环境(), { headers: { 'User-Agent': 'git/2.40.0' } })).text()).toBe(html);
		还原上游 = ua模拟.恢复;

		const 部分模拟 = 安装上游(() => new Response(html, { status: 206, headers: { 'content-type': 'text/html' } }));
		expect(await (await 发请求('/video')).text()).toBe(html);
		还原上游 = 部分模拟.恢复;
	});

	it('HEAD 请求不带响应体', async () => {
		const 模拟 = 安装上游(() => new Response(null, { status: 200, headers: { 'content-type': 'text/html', 'content-length': '100' } }));
		const 响应 = await 发请求('/page', 创建环境(), { method: 'HEAD' });
		expect(响应.status).toBe(200);
		expect(await 响应.text()).toBe('');
		expect(模拟.记录[0].method).toBe('HEAD');
		expect(响应.headers.get('content-type')).toBe('text/html');
	});

	it('上游返回 204 时无响应体', async () => {
		安装上游(() => new Response(null, { status: 204 }));
		const 响应 = await 发请求('/x', 创建环境(), { method: 'POST', body: 'data' });
		expect(响应.status).toBe(204);
		expect(await 响应.text()).toBe('');
	});

	it('POST 请求转发请求体', async () => {
		const 模拟 = 安装上游(() => new Response('created', { status: 201, headers: { 'content-type': 'text/plain' } }));
		const 响应 = await 发请求('/api', 创建环境(), { method: 'POST', body: 'payload', headers: { 'content-type': 'text/plain' } });
		expect(响应.status).toBe(201);
		expect(模拟.记录[0].method).toBe('POST');
	});
});

describe('字符集处理', () => {
	it('GBK 页面按 meta 检测并解码，改写后声明为 utf-8', async () => {
		const 前半 = new TextEncoder().encode('<html><head><meta charset="gbk"></head><body>');
		const 后半 = new TextEncoder().encode('<a href="https://example.com/x">');
		const 结尾 = new TextEncoder().encode('</a></body></html>');
		const gbk字节 = 拼接字节(
			前半,
			[0xd6, 0xd0, 0xce, 0xc4],
			后半,
			[0xc1, 0xb4, 0xbd, 0xd3],
			结尾,
		);
		安装上游(() => new Response(gbk字节, { headers: { 'content-type': 'text/html' } }));
		const 响应 = await 发请求('/gbk');
		expect(响应.headers.get('content-type')).toBe('text/html; charset=utf-8');
		const 文本 = await 响应.text();
		expect(文本).toContain('中文');
		expect(文本).toContain('链接');
		expect(文本).toContain('href="https://proxy.example/x"');
		expect(文本).toContain('<meta charset="utf-8">');
	});

	it('Content-Type 声明 charset=gbk 时优先使用', async () => {
		const 前半 = new TextEncoder().encode('<html><head><meta charset="utf-8"></head><body>');
		const 后半 = new TextEncoder().encode('</body></html>');
		const gbk字节 = 拼接字节(前半, [0xd6, 0xd0, 0xce, 0xc4], 后半);
		安装上游(() => new Response(gbk字节, { headers: { 'content-type': 'text/html; charset=gbk' } }));
		const 响应 = await 发请求('/gbk');
		expect(响应.headers.get('content-type')).toBe('text/html; charset=utf-8');
		const 文本 = await 响应.text();
		expect(文本).toContain('中文');
		expect(文本).toContain('<meta charset="utf-8">');
	});

	it('CSS 的 @charset 声明被替换', async () => {
		const 字节 = 拼接字节(new TextEncoder().encode('@charset "gbk";\na{background:url(https://cdn.example.com/a.png)}'));
		安装上游(() => new Response(字节, { headers: { 'content-type': 'text/css; charset=gbk' } }));
		const 响应 = await 发请求('/a.css', 创建环境({ PROXY_RESOURCE_DOMAINS: ['cdn.example.com'] }));
		expect(响应.headers.get('content-type')).toBe('text/css; charset=utf-8');
		const 文本 = await 响应.text();
		expect(文本.startsWith('@charset "utf-8";')).toBe(true);
		expect(文本).toContain('https://proxy.example/https://cdn.example.com/a.png');
	});

	it('UTF-16 响应原样返回字节，不修改头和响应体', async () => {
		const 字节 = new Uint8Array([0xff, 0xfe, 0x3c, 0x00, 0x61, 0x00]);
		安装上游(() => new Response(字节, { headers: { 'content-type': 'text/html' } }));
		const 响应 = await 发请求('/utf16');
		expect(响应.headers.get('content-type')).toBe('text/html');
		expect(new Uint8Array(await 响应.arrayBuffer())).toEqual(字节);
	});
});

describe('缓存', () => {
	it('可缓存响应写入缓存并命中，命中时还原 Cache-Control', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		const 模拟 = 安装上游(
			() => new Response('<html><head></head><body>v1</body></html>', { headers: { 'content-type': 'text/html', 'cache-control': 'max-age=60' } }),
		);
		const env = 创建环境();
		const 第一次 = await 发请求('/page', env);
		expect(第一次.headers.get('cache-control')).toBe('max-age=60');
		expect(安装.键列表().length).toBe(1);
		expect(await 第一次.text()).toContain('v1');

		const 第二次 = await 发请求('/page', env);
		expect(模拟.调用次数()).toBe(1);
		expect(第二次.headers.get('cache-control')).toBe('max-age=60');
		expect(第二次.headers.get('x-proxy-original-cache-control')).toBeNull();
		expect(await 第二次.text()).toContain('v1');
	});

	it('JS 静态资源无 Cache-Control 时也缓存，且缓存键包含代理源', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		const 模拟 = 安装上游(() => new Response('var a="https://example.com/x"', { headers: { 'content-type': 'application/javascript' } }));
		await 发请求('/a.js');
		expect(安装.键列表().length).toBe(1);
		expect(安装.键列表()[0]).toContain('https%3A%2F%2Fproxy.example');
		await 发请求('/a.js');
		expect(模拟.调用次数()).toBe(1);
	});

	it('no-store、Set-Cookie、Vary 不匹配、非 200 不缓存', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		安装上游(() => new Response('a', { headers: { 'content-type': 'text/plain', 'cache-control': 'no-store' } }));
		await 发请求('/a');
		安装上游(() => new Response('b', { headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60', 'set-cookie': 'x=1' } }));
		await 发请求('/b');
		安装上游(() => new Response('c', { headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60', vary: 'Accept-Language' } }));
		await 发请求('/c');
		安装上游(() => new Response('d', { status: 404, headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60' } }));
		await 发请求('/d');
		expect(安装.键列表().length).toBe(0);
	});

	it('带敏感请求头时不缓存也不查缓存', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		const 模拟 = 安装上游(() => new Response('ok', { headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60' } }));
		await 发请求('/a', 创建环境(), { headers: { Cookie: 'session=1' } });
		await 发请求('/a', 创建环境(), { headers: { Authorization: 'Bearer x' } });
		await 发请求('/a', 创建环境(), { headers: { Range: 'bytes=0-1' } });
		expect(安装.键列表().length).toBe(0);
		expect(模拟.调用次数()).toBe(3);
	});

	it('只有代理会话 Cookie 不算敏感 Cookie', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		安装上游(() => new Response('ok', { headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60' } }));
		await 发请求('/a', 创建环境(), { headers: { Cookie: '__proxy_auth=something' } });
		expect(安装.键列表().length).toBe(1);
	});

	it('development 环境不使用缓存', async () => {
		const 安装 = 安装内存缓存();
		还原缓存 = 安装.恢复;
		const 模拟 = 安装上游(() => new Response('ok', { headers: { 'content-type': 'text/plain', 'cache-control': 'max-age=60' } }));
		const env = 创建环境({ ENVIRONMENT: 'development' });
		await 发请求('/a', env);
		await 发请求('/a', env);
		expect(安装.键列表().length).toBe(0);
		expect(模拟.调用次数()).toBe(2);
	});
});

describe('上游错误', () => {
	it('无法连接上游返回 502', async () => {
		安装上游(() => {
			throw new TypeError('network down');
		});
		const 响应 = await 发请求('/x', 创建环境({ MAX_RETRIES: '1' }));
		expect(响应.status).toBe(502);
		expect(await 响应.text()).toBe('无法连接上游服务器');
	});

	it('上游超时返回 408', async () => {
		安装上游(
			(信息) =>
				new Promise<Response>((_, 拒绝) => {
					信息.signal?.addEventListener('abort', () => 拒绝(new DOMException('aborted', 'AbortError')));
				}),
		);
		const 响应 = await 发请求('/x', 创建环境({ TIMEOUT_SECONDS: '1' }));
		expect(响应.status).toBe(408);
		expect(await 响应.text()).toBe('上游响应超时');
	});
});
