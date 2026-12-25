import { describe, it, expect } from 'vitest';
import { 生成客户端脚本, 注入客户端脚本, 注入JavaScript客户端脚本 } from '../src/client-script';
import { 创建配置 } from './测试辅助';

const 配置 = 创建配置({
	PROXY_HOSTNAME: 'example.com',
	PROXY_PROTOCOL: 'https://',
	PROXY_RESOURCE_DOMAINS: ['cdn.example.com'],
	PROXY_REDIRECT_DOMAINS: { 'go.example.com': 'target.example.org' },
});

describe('生成客户端脚本', () => {
	it('嵌入规则 JSON', () => {
		const 脚本 = 生成客户端脚本(配置);
		expect(脚本).toContain('"主站":"example.com"');
		expect(脚本).toContain('"主站协议":"https:"');
		expect(脚本).toContain('"路径主机":["cdn.example.com"]');
		expect(脚本).toContain('"域名映射":{"go.example.com":"target.example.org"}');
	});

	it('是一个自执行函数并定义关键函数', () => {
		const 脚本 = 生成客户端脚本(配置);
		expect(脚本.startsWith('(function () {')).toBe(true);
		expect(脚本.trimEnd().endsWith('})();')).toBe(true);
		for (const 名称 of ['转发地址', '替换链接中的域名', '转发srcset', '转发属性值']) {
			expect(脚本).toContain('function ' + 名称);
		}
		for (const 接口 of [
			'setAttribute',
			'setAttributeNS',
			'XMLHttpRequest',
			'sendBeacon',
			'globalThis.open',
			'WebSocket',
			'EventSource',
			'Worker',
			'mousedown',
			'contextmenu',
			'submit',
			'globalThis.fetch',
			'__proxyClientInstalled',
		]) {
			expect(脚本, 接口).toContain(接口);
		}
	});

	it('把 < 转义为 \\u003c', () => {
		const 带尖括号 = 创建配置({ PROXY_HOSTNAME: 'exa<mple.com' });
		const 脚本 = 生成客户端脚本(带尖括号);
		expect(脚本).not.toContain('<');
		expect(脚本).toContain('\\u003c');
	});

	it('去掉协议末尾的斜杠', () => {
		expect(生成客户端脚本(配置)).toContain('"主站协议":"https:"');
		const http配置 = 创建配置({ PROXY_PROTOCOL: 'http://' });
		expect(生成客户端脚本(http配置)).toContain('"主站协议":"http:"');
	});
});

describe('注入客户端脚本', () => {
	it('插入到 head 开始标签之后', () => {
		const 结果 = 注入客户端脚本('<html><head lang="zh"><title>t</title></head></html>', 配置);
		expect(结果.indexOf('<script data-proxy-inject>')).toBe('<html><head lang="zh">'.length);
		expect(结果).toContain('</script><title>t</title>');
	});

	it('没有 head 时插入到 html 之后', () => {
		const 结果 = 注入客户端脚本('<html><body>x</body></html>', 配置);
		expect(结果.indexOf('<script data-proxy-inject>')).toBe('<html>'.length);
	});

	it('只有 body 时插入到 body 之后', () => {
		const 结果 = 注入客户端脚本('<body>x</body>', 配置);
		expect(结果.indexOf('<script data-proxy-inject>')).toBe('<body>'.length);
	});

	it('只有 doctype 时插入到 doctype 之后', () => {
		const 结果 = 注入客户端脚本('<!DOCTYPE html>\n<p>x</p>', 配置);
		expect(结果.indexOf('<script data-proxy-inject>')).toBe('<!DOCTYPE html>'.length);
	});

	it('都没有时放在最前面', () => {
		const 结果 = 注入客户端脚本('<p>x</p>', 配置);
		expect(结果.startsWith('<script data-proxy-inject>')).toBe(true);
		expect(结果.endsWith('</script><p>x</p>')).toBe(true);
	});

	it('大小写不敏感且跳过引号中的 >', () => {
		const 结果 = 注入客户端脚本('<HEAD data-x="a>b"><title>x</title>', 配置);
		expect(结果.indexOf('<script data-proxy-inject>')).toBe('<HEAD data-x="a>b">'.length);
	});
});

describe('注入 JavaScript 客户端脚本', () => {
	it('在普通脚本开头注入客户端脚本', () => {
		const 结果 = 注入JavaScript客户端脚本('var a = 1;', 配置);
		expect(结果).toContain('__proxyClientInstalled');
		expect(结果.endsWith('var a = 1;')).toBe(true);
	});

	it('保留脚本开头的 use strict 指令', () => {
		const 结果 = 注入JavaScript客户端脚本('"use strict";\nvar a = 1;', 配置);
		expect(结果.startsWith('"use strict";')).toBe(true);
		expect(结果).toContain('__proxyClientInstalled');
		expect(结果.endsWith('\nvar a = 1;')).toBe(true);
	});

	it('在 Worker 作用域中可以改写 XHR 和 fetch 地址且只安装一次', () => {
		const 脚本 = 生成客户端脚本(配置);
		const 记录: string[] = [];
		class 假XHR {
			open(_方法: string, 地址: string) {
				记录.push('xhr:' + 地址);
			}
		}
		const 假全局: Record<string, unknown> = {};
		假全局.fetch = (地址: string) => {
			记录.push('fetch:' + 地址);
		};
		const 假位置 = { origin: 'https://proxy.example', pathname: '/static/a.js' };
		const 运行 = new Function('globalThis', 'location', 'XMLHttpRequest', 'fetch', 'URL', 'Request', 脚本);
		运行(假全局, 假位置, 假XHR, undefined, URL, Request);
		const 第一次fetch = 假全局.fetch as (地址: string) => void;
		运行(假全局, 假位置, 假XHR, undefined, URL, Request);
		expect(假全局.fetch as unknown).toBe(第一次fetch);
		new 假XHR().open('GET', 'https://cdn.example.com/a.js');
		第一次fetch('https://example.com/x');
		expect(记录).toEqual(['xhr:https://proxy.example/https://cdn.example.com/a.js', 'fetch:https://proxy.example/x']);
	});
});
