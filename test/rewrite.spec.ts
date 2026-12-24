import { describe, it, expect } from 'vitest';
import {
	解析目标地址,
	映射为代理地址,
	改写文本中的地址,
	改写HTML,
	替换链接中的域名,
	检测字符集,
	声明为UTF8,
	替换字符集声明,
	选择改写方式,
} from '../src/rewrite';
import { 创建配置 } from './测试辅助';

const 代理源 = 'https://proxy.example';
const 配置 = 创建配置({
	PROXY_HOSTNAME: 'example.com',
	PROXY_PROTOCOL: 'https://',
	PROXY_RESOURCE_DOMAINS: ['cdn.example.com'],
	PROXY_REDIRECT_DOMAINS: { 'go.example.com': 'target.example.org' },
});

describe('解析目标地址', () => {
	it('根路径形式', () => {
		const 目标 = 解析目标地址('/user/repo', '?a=1&b=2', 配置)!;
		expect(目标.href).toBe('https://example.com/user/repo?a=1&b=2');
		expect(解析目标地址('/', '', 配置)!.href).toBe('https://example.com/');
	});

	it('http 协议配置', () => {
		const 配置HTTP = 创建配置({ PROXY_HOSTNAME: 'example.com', PROXY_PROTOCOL: 'http://' });
		expect(解析目标地址('/x', '', 配置HTTP)!.href).toBe('http://example.com/x');
	});

	it('路径前缀形式', () => {
		expect(解析目标地址('/https://cdn.example.com/x.png', '', 配置)!.href).toBe('https://cdn.example.com/x.png');
		expect(解析目标地址('/http://cdn.example.com/x.png', '?v=1', 配置)!.href).toBe('http://cdn.example.com/x.png?v=1');
		expect(解析目标地址('/HTTPS://CDN.EXAMPLE.COM/x', '', 配置)!.href).toBe('https://cdn.example.com/x');
	});

	it('整个地址被编码', () => {
		const 编码 = encodeURIComponent('https://cdn.example.com/a b.png');
		expect(解析目标地址('/' + 编码, '', 配置)!.href).toBe('https://cdn.example.com/a%20b.png');
		expect(解析目标地址('/https%3A%2F%2Fcdn.example.com%2Fx', '', 配置)!.href).toBe('https://cdn.example.com/x');
	});

	it('合并请求查询串', () => {
		expect(解析目标地址('/https://cdn.example.com/x', '?a=1', 配置)!.search).toBe('?a=1');
		expect(解析目标地址('/https://cdn.example.com/x?b=2', '?a=1', 配置)!.search).toBe('?b=2&a=1');
		const 编码 = encodeURIComponent('https://cdn.example.com/x?b=2');
		expect(解析目标地址('/' + 编码, '?a=1', 配置)!.search).toBe('?b=2&a=1');
	});

	it('拒绝不在白名单中的主机', () => {
		expect(解析目标地址('/https://evil.com/x', '', 配置)).toBeNull();
		expect(解析目标地址('/https://cdn.example.com.evil.com/x', '', 配置)).toBeNull();
		expect(解析目标地址('/https://cdn.example.com:8443/x', '', 配置)).toBeNull();
		expect(解析目标地址('/https://sub.cdn.example.com/x', '', 配置)).toBeNull();
	});

	it('拒绝带用户信息的地址', () => {
		expect(解析目标地址('/https://user@cdn.example.com/x', '', 配置)).toBeNull();
		expect(解析目标地址('/https://user:pass@cdn.example.com/x', '', 配置)).toBeNull();
	});

	it('拒绝无法解析的地址', () => {
		expect(解析目标地址('/https%3A%2F%2F%E0%A4%A', '', 配置)).toBeNull();
		expect(解析目标地址('/https%3A%2F%2F', '', 配置)).toBeNull();
		expect(解析目标地址('/https:foo', '', 配置)).toBeNull();
		expect(解析目标地址('/http%3A%2F%2Fcdn.example.com%2Fx', '', 配置)!.href).toBe('http://cdn.example.com/x');
	});
});

describe('映射为代理地址', () => {
	const 基准 = 'https://example.com/dir/page';
	it('主站地址映射为根路径形式', () => {
		expect(映射为代理地址('https://example.com/a?b=1#c', 基准, 代理源, 配置)).toBe('https://proxy.example/a?b=1#c');
		expect(映射为代理地址('rel', 基准, 代理源, 配置)).toBe('https://proxy.example/dir/rel');
		expect(映射为代理地址('/rel', 基准, 代理源, 配置)).toBe('https://proxy.example/rel');
	});
	it('资源域名映射为路径前缀形式', () => {
		expect(映射为代理地址('https://cdn.example.com/x.png?a=1', 基准, 代理源, 配置)).toBe(
			'https://proxy.example/https://cdn.example.com/x.png?a=1',
		);
		expect(映射为代理地址('http://cdn.example.com/x', 基准, 代理源, 配置)).toBe(
			'https://proxy.example/http://cdn.example.com/x',
		);
	});
	it('其他主机和非法地址返回 null', () => {
		expect(映射为代理地址('https://other.com/x', 基准, 代理源, 配置)).toBeNull();
		expect(映射为代理地址('http://[bad', 基准, 代理源, 配置)).toBeNull();
	});
});

describe('改写文本中的地址', () => {
	const 改写 = (文本: string, 配置项 = 配置, 源 = 代理源) => 改写文本中的地址(文本, 源, 配置项);

	it('主站的五种写法', () => {
		expect(改写('https://example.com/a?b=1')).toBe('https://proxy.example/a?b=1');
		expect(改写('http://example.com/a')).toBe('https://proxy.example/a');
		expect(改写('//example.com/a')).toBe('https://proxy.example/a');
		expect(改写('ws://example.com/ws')).toBe('wss://proxy.example/ws');
		expect(改写('wss://example.com/ws')).toBe('wss://proxy.example/ws');
		expect(改写(encodeURIComponent('https://example.com/x'))).toBe(encodeURIComponent('https://proxy.example') + '%2Fx');
		expect(改写('https:\\/\\/example.com\\/a')).toBe('https:\\/\\/proxy.example\\/a');
	});

	it('http 代理源下的 ws 替换', () => {
		expect(改写('ws://example.com/ws', 配置, 'http://proxy.example')).toBe('ws://proxy.example/ws');
		expect(改写('https://example.com/a', 配置, 'http://proxy.example')).toBe('http://proxy.example/a');
	});

	it('资源域名的五种写法', () => {
		expect(改写('https://cdn.example.com/x.png')).toBe('https://proxy.example/https://cdn.example.com/x.png');
		expect(改写('http://cdn.example.com/x.png')).toBe('https://proxy.example/https://cdn.example.com/x.png');
		expect(改写('//cdn.example.com/x.png')).toBe('https://proxy.example/https://cdn.example.com/x.png');
		expect(改写('ws://cdn.example.com/s')).toBe('wss://proxy.example/https://cdn.example.com/s');
		expect(改写('wss://cdn.example.com/s')).toBe('wss://proxy.example/https://cdn.example.com/s');
		const 编码 = encodeURIComponent('https://cdn.example.com/x');
		expect(改写(编码)).toBe(encodeURIComponent('https://proxy.example/https://cdn.example.com') + '%2Fx');
		expect(改写('https:\\/\\/cdn.example.com\\/x')).toBe('https:\\/\\/proxy.example\\/https:\\/\\/cdn.example.com\\/x');
	});

	it('边界情况', () => {
		expect(改写('xhttps://example.com')).toBe('xhttps://example.com');
		expect(改写('1https://example.com')).toBe('1https://example.com');
		expect(改写('_https://example.com')).toBe('_https://example.com');
		expect(改写('a.https://example.com')).toBe('a.https://example.com');
		expect(改写('https://sub.example.com/x')).toBe('https://sub.example.com/x');
		expect(改写('https://example.com.evil.com/x')).toBe('https://example.com.evil.com/x');
		expect(改写('https://example.com:8443/x')).toBe('https://example.com:8443/x');
		expect(改写('https%3A%2F%2Fexample.com%3A8443')).toBe('https%3A%2F%2Fexample.com%3A8443');
		expect(改写('foo=//example.com/x')).toBe('foo=https://proxy.example/x');
		expect(改写('a: //example.com')).toBe('a: https://proxy.example');
		expect(改写('https://example.com/p?u=https://example.com/q')).toBe(
			'https://proxy.example/p?u=https://proxy.example/q',
		);
		expect(改写('（https://example.com/x）')).toBe('（https://proxy.example/x）');
	});

	it('主机名不区分大小写并保留后面的路径', () => {
		expect(改写('HTTPS://EXAMPLE.COM/Path?Q=1#H')).toBe('https://proxy.example/Path?Q=1#H');
	});

	it('已经改写过的地址不会再次改写', () => {
		const 一次 = 改写('https://cdn.example.com/x https://example.com/y //cdn.example.com/z');
		expect(改写(一次)).toBe(一次);
		expect(一次).toContain('https://proxy.example/https://cdn.example.com/x');
	});

	it('不含特殊标记的文本直接返回', () => {
		const 文本 = 'hello world example.com';
		expect(改写文本中的地址(文本, 代理源, 配置)).toBe(文本);
		expect(改写('')).toBe('');
	});

	it('跳转域名映射不在文本改写中处理', () => {
		expect(改写('https://go.example.com/x')).toBe('https://go.example.com/x');
	});
});

describe('替换链接中的域名', () => {
	it('命中的链接替换主机', () => {
		expect(替换链接中的域名('https://go.example.com/a?b=1#c', 配置)).toBe('https://target.example.org/a?b=1#c');
		expect(替换链接中的域名('http://go.example.com/a', 配置)).toBe('http://target.example.org/a');
		expect(替换链接中的域名('//go.example.com/a', 配置)).toBe('//target.example.org/a');
		expect(替换链接中的域名('HTTPS://GO.EXAMPLE.COM/A', 配置)).toBe('https://target.example.org/A');
	});

	it('不命中和非法地址返回 null', () => {
		expect(替换链接中的域名('https://other.com/a', 配置)).toBeNull();
		expect(替换链接中的域名('/relative', 配置)).toBeNull();
		expect(替换链接中的域名('https://go.example.com.evil.com/a', 配置)).toBeNull();
		expect(替换链接中的域名('javascript:alert(1)', 配置)).toBeNull();
		expect(替换链接中的域名('http://[bad', 配置)).toBeNull();
		expect(替换链接中的域名('', 配置)).toBeNull();
	});

	it('带端口的映射', () => {
		const 带端口 = 创建配置({ PROXY_REDIRECT_DOMAINS: { 'go.example.com:8443': 'target.example.org:9443' } });
		expect(替换链接中的域名('https://go.example.com:8443/a', 带端口)).toBe('https://target.example.org:9443/a');
		expect(替换链接中的域名('https://go.example.com/a', 带端口)).toBeNull();
	});

	it('不会误判原型链上的属性名', () => {
		expect(替换链接中的域名('https://constructor/a', 配置)).toBeNull();
		expect(替换链接中的域名('https://__proto__/a', 配置)).toBeNull();
	});
});

describe('改写HTML', () => {
	const 改写 = (html: string, 允许数据块 = false) => 改写HTML(html, 代理源, 配置, 允许数据块);

	it('改写标签属性，不改写正文文字', () => {
		expect(改写('<p>https://example.com/x</p>')).toBe('<p>https://example.com/x</p>');
		expect(改写('<a href="https://example.com/x">https://example.com/x</a>')).toBe(
			'<a href="https://proxy.example/x">https://example.com/x</a>',
		);
	});

	it('注释不改写', () => {
		expect(改写('<!-- <a href="https://example.com/x"> -->')).toBe('<!-- <a href="https://example.com/x"> -->');
	});

	it('< 后不是标签时当作普通字符', () => {
		expect(改写('1 < 2 && https://example.com/x')).toBe('1 < 2 && https://example.com/x');
		expect(改写('<div>a < b <a href=https://example.com/x>c</a></div>')).toBe(
			'<div>a < b <a href=https://proxy.example/x>c</a></div>',
		);
	});

	it('标签结束符跳过引号内部', () => {
		const 输入 = '<div title="a>b" data-url="https://example.com/x">t</div>';
		expect(改写(输入)).toBe('<div title="a>b" data-url="https://proxy.example/x">t</div>');
	});

	it('script 与 style 内容按 type 判断', () => {
		expect(改写('<script>fetch("https://example.com/x")</script>')).toBe(
			'<script>fetch("https://proxy.example/x")</script>',
		);
		expect(改写('<script type="module">import "https://example.com/m.js"</script>')).toBe(
			'<script type="module">import "https://proxy.example/m.js"</script>',
		);
		expect(改写('<script type="application/json">{"u":"https://example.com/x"}</script>')).toBe(
			'<script type="application/json">{"u":"https://example.com/x"}</script>',
		);
		expect(改写('<script type="application/json">{"u":"https://example.com/x"}</script>', true)).toBe(
			'<script type="application/json">{"u":"https://proxy.example/x"}</script>',
		);
		expect(改写('<script type="importmap">{"i":{"a":"https://cdn.example.com/a.js"}}</script>')).toBe(
			'<script type="importmap">{"i":{"a":"https://proxy.example/https://cdn.example.com/a.js"}}</script>',
		);
		expect(改写('<script data-type="application/json">"https://example.com/x"</script>')).toBe(
			'<script data-type="application/json">"https://proxy.example/x"</script>',
		);
		expect(改写('<style>body{background:url(https://cdn.example.com/a.png)}</style>')).toBe(
			'<style>body{background:url(https://proxy.example/https://cdn.example.com/a.png)}</style>',
		);
		expect(改写('<style type="text/css">a{background:url(https://cdn.example.com/a.png)}</style>')).toBe(
			'<style type="text/css">a{background:url(https://proxy.example/https://cdn.example.com/a.png)}</style>',
		);
		expect(改写('<style type="text/plain">https://example.com/x</style>')).toBe(
			'<style type="text/plain">https://example.com/x</style>',
		);
	});

	it('script 内容不受链接映射影响', () => {
		expect(改写('<script>var u="https://go.example.com/x";</script>')).toBe(
			'<script>var u="https://go.example.com/x";</script>',
		);
	});

	it('跳转域名替换只作用于 a 和 area 的 href', () => {
		expect(改写('<a href="https://go.example.com/x">x</a>')).toBe('<a href="https://target.example.org/x">x</a>');
		expect(改写("<a href='https://go.example.com/x' class=\"c\">x</a>")).toBe(
			"<a href='https://target.example.org/x' class=\"c\">x</a>",
		);
		expect(改写('<a href=https://go.example.com/x>y</a>')).toBe('<a href=https://target.example.org/x>y</a>');
		expect(改写('<area href="//go.example.com/x">')).toBe('<area href="//target.example.org/x">');
		expect(改写('<img src="https://go.example.com/x">')).toBe('<img src="https://go.example.com/x">');
		expect(改写('<a data-href="https://go.example.com/x" xlink:href="https://go.example.com/y">z</a>')).toBe(
			'<a data-href="https://go.example.com/x" xlink:href="https://go.example.com/y">z</a>',
		);
		expect(改写('<link href="https://go.example.com/a.css">')).toBe('<link href="https://go.example.com/a.css">');
		expect(改写('<a href="https://go.example.com/a\nb">x</a>')).toBe('<a href="https://target.example.org/ab">x</a>');
	});

	it('链接同时命中地址改写与跳转映射', () => {
		expect(改写('<a href="https://example.com/x">x</a>')).toBe('<a href="https://proxy.example/x">x</a>');
		expect(改写('<img src="https://cdn.example.com/a.png" srcset="https://cdn.example.com/a.png 1x, https://cdn.example.com/b.png 2x">')).toBe(
			'<img src="https://proxy.example/https://cdn.example.com/a.png" srcset="https://proxy.example/https://cdn.example.com/a.png 1x, https://proxy.example/https://cdn.example.com/b.png 2x">',
		);
	});

	it('不完整的标签和注释保持原样', () => {
		expect(改写('abc <div')).toBe('abc <div');
		expect(改写('abc <!-- 未结束')).toBe('abc <!-- 未结束');
		expect(改写('abc <')).toBe('abc <');
	});

	it('闭合标签大小写不敏感', () => {
		expect(改写('<SCRIPT>var u="https://example.com/x";</SCRIPT>')).toBe(
			'<SCRIPT>var u="https://proxy.example/x";</SCRIPT>',
		);
	});
});

describe('字符集处理', () => {
	const 编码 = (文本: string) => new TextEncoder().encode(文本);

	it('检测字符集', () => {
		expect(检测字符集('text/html', 编码('hello'))).toBe('utf-8');
		expect(检测字符集('text/html; charset=GBK', 编码('hello'))).toBe('gbk');
		expect(检测字符集('text/html; charset="GBK"', 编码('hello'))).toBe('gbk');
		expect(检测字符集('text/html', new Uint8Array([0xef, 0xbb, 0xbf, 0x61]))).toBe('utf-8');
		expect(检测字符集('text/html; charset=gbk', new Uint8Array([0xef, 0xbb, 0xbf]))).toBe('utf-8');
		expect(检测字符集('text/html', new Uint8Array([0xff, 0xfe, 0x61, 0x00]))).toBeNull();
		expect(检测字符集('text/html', new Uint8Array([0xfe, 0xff, 0x00, 0x61]))).toBeNull();
		expect(检测字符集('text/html', 编码('<meta charset="gb2312">'))).toBe('gb2312');
		expect(检测字符集('text/html; charset=utf-8', 编码('<meta charset="gb2312">'))).toBe('utf-8');
		expect(检测字符集('text/html', 编码('<meta http-equiv="Content-Type" content="text/html; charset=Shift_JIS">'))).toBe('shift_jis');
		expect(检测字符集('text/html', 编码('<?xml version="1.0" encoding="ISO-8859-1"?>'))).toBe('iso-8859-1');
	});

	it('meta 超过 4096 字节时不检测', () => {
		const 填充 = 'a'.repeat(5000);
		expect(检测字符集('text/html', 编码(填充 + '<meta charset="gbk">'))).toBe('utf-8');
	});

	it('声明为UTF8', () => {
		expect(声明为UTF8('text/html')).toBe('text/html; charset=utf-8');
		expect(声明为UTF8('text/html; charset=gbk')).toBe('text/html; charset=utf-8');
		expect(声明为UTF8('text/html; charset="gbk"')).toBe('text/html; charset=utf-8');
		expect(声明为UTF8('text/html; charset=gbk; foo=bar')).toBe('text/html; charset=utf-8; foo=bar');
		expect(声明为UTF8('text/html; foo=bar')).toBe('text/html; foo=bar; charset=utf-8');
	});

	it('替换字符集声明', () => {
		expect(替换字符集声明('<meta charset="gbk"><meta charset="gbk">', 'html')).toBe('<meta charset="utf-8"><meta charset="gbk">');
		expect(替换字符集声明('<meta http-equiv="Content-Type" content="text/html; charset=gbk">', 'html')).toBe(
			'<meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
		);
		expect(替换字符集声明('<?xml version="1.0" encoding="gbk"?><html></html>', 'html')).toBe(
			'<?xml version="1.0" encoding="utf-8"?><html></html>',
		);
		expect(替换字符集声明('@charset "gbk";\nbody{}', '整体')).toBe('@charset "utf-8";\nbody{}');
		expect(替换字符集声明('body{}\n@charset "gbk";', '整体')).toBe('body{}\n@charset "gbk";');
		expect(替换字符集声明('<?xml version="1.0" encoding="gbk"?>', '整体')).toBe('<?xml version="1.0" encoding="utf-8"?>');
		expect(替换字符集声明('no declaration', 'html')).toBe('no declaration');
		expect(替换字符集声明('no declaration', '整体')).toBe('no declaration');
	});
});

describe('选择改写方式', () => {
	it('HTML 类型', () => {
		expect(选择改写方式('text/html', false)).toBe('html');
		expect(选择改写方式('text/html; charset=utf-8', false)).toBe('html');
		expect(选择改写方式('TEXT/HTML', false)).toBe('html');
		expect(选择改写方式('application/xhtml+xml', false)).toBe('html');
	});
	it('整体改写类型', () => {
		expect(选择改写方式('text/javascript', false)).toBe('整体');
		expect(选择改写方式('application/javascript; charset=utf-8', false)).toBe('整体');
		expect(选择改写方式('application/ecmascript', false)).toBe('整体');
		expect(选择改写方式('text/css', false)).toBe('整体');
		expect(选择改写方式('image/svg+xml', false)).toBe('整体');
	});
	it('JSON 由开关控制', () => {
		expect(选择改写方式('application/json', false)).toBeNull();
		expect(选择改写方式('application/json; charset=utf-8', true)).toBe('整体');
		expect(选择改写方式('application/ld+json', true)).toBe('整体');
		expect(选择改写方式('application/ld+json', false)).toBeNull();
	});
	it('其他类型不改写', () => {
		expect(选择改写方式('text/plain', true)).toBeNull();
		expect(选择改写方式('application/xml', true)).toBeNull();
		expect(选择改写方式('image/png', true)).toBeNull();
		expect(选择改写方式(null, true)).toBeNull();
		expect(选择改写方式('', true)).toBeNull();
	});
});
