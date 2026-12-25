import { describe, it, expect } from 'vitest';
import { 获取配置, 解析配置 } from '../src/config';
import { 创建环境 } from './测试辅助';

describe('配置解析', () => {
	it('全部使用默认值', () => {
		const 配置 = 解析配置({ PROXY_HOSTNAME: 'Example.COM' });
		expect(配置.ENVIRONMENT).toBe('production');
		expect(配置.PASSWORD).toBe('');
		expect(配置.PROXY_HOSTNAME).toBe('example.com');
		expect(配置.PROXY_PROTOCOL).toBe('https://');
		expect(配置.PROXY_RESOURCE_DOMAINS).toEqual([]);
		expect(配置.PROXY_REDIRECT_DOMAINS).toEqual({});
		expect(配置.TIMEOUT_SECONDS).toBe(30);
		expect(配置.MAX_RETRIES).toBe(3);
		expect(配置.RETRY_DELAY_MS).toBe(500);
		expect(配置.PROXY_REWRITE_JSON).toBe(false);
		expect(配置.PROXY_REWRITE_DATA_BLOCKS).toBe(false);
		expect(配置.PROXY_INJECT_CLIENT_SCRIPT).toBe(true);
		expect(配置.PROXY_INJECT_WORKER_SCRIPT).toBe(false);
		expect([...配置.ALLOWED_PATH_HOSTS].sort()).toEqual(['example.com']);
		expect('PROXY_DOMAINS' in 配置).toBe(false);
	});

	it('缺少 PROXY_HOSTNAME 时报错', () => {
		expect(() => 解析配置({})).toThrow(/代理参数设置错误/);
		expect(() => 解析配置({ PROXY_HOSTNAME: '   ' })).toThrow(/代理参数设置错误/);
	});

	it('空值和 null 视为未设置', () => {
		const 配置 = 解析配置({
			PROXY_HOSTNAME: 'example.com',
			PASSWORD: null,
			PROXY_PROTOCOL: '',
			TIMEOUT_SECONDS: '',
			MAX_RETRIES: null,
			RETRY_DELAY_MS: '   ',
			PROXY_REWRITE_JSON: '',
		});
		expect(配置.PASSWORD).toBe('');
		expect(配置.PROXY_PROTOCOL).toBe('https://');
		expect(配置.TIMEOUT_SECONDS).toBe(30);
		expect(配置.MAX_RETRIES).toBe(3);
		expect(配置.RETRY_DELAY_MS).toBe(500);
		expect(配置.PROXY_REWRITE_JSON).toBe(false);
	});

	it('支持 JSON 字符串与直接传入数组/对象', () => {
		const 甲 = 解析配置(
			创建环境({
				PROXY_RESOURCE_DOMAINS: '["CDN.Example.com", " STATIC.example.com ", ""]',
				PROXY_REDIRECT_DOMAINS: '{"A.example.com":" B.example.org "}',
			}),
		);
		expect(甲.PROXY_RESOURCE_DOMAINS).toEqual(['cdn.example.com', 'static.example.com']);
		expect(甲.PROXY_REDIRECT_DOMAINS).toEqual({ 'a.example.com': 'b.example.org' });
		const 乙 = 解析配置(
			创建环境({
				PROXY_RESOURCE_DOMAINS: ['Img.Example.com'],
				PROXY_REDIRECT_DOMAINS: { 'x.example.com': 'https://Y.example.net/some/path' },
			}),
		);
		expect(乙.PROXY_RESOURCE_DOMAINS).toEqual(['img.example.com']);
		expect(乙.PROXY_REDIRECT_DOMAINS).toEqual({ 'x.example.com': 'y.example.net' });
	});

	it('不合法的 JSON 报错', () => {
		expect(() => 解析配置(创建环境({ PROXY_RESOURCE_DOMAINS: '[bad' }))).toThrow(/代理参数设置错误/);
		expect(() => 解析配置(创建环境({ PROXY_REDIRECT_DOMAINS: '{bad' }))).toThrow(/代理参数设置错误/);
	});

	it('PROXY_PROTOCOL 不区分大小写且转为小写', () => {
		expect(解析配置(创建环境({ PROXY_PROTOCOL: 'HTTP://' })).PROXY_PROTOCOL).toBe('http://');
		expect(解析配置(创建环境({ PROXY_PROTOCOL: 'Https://' })).PROXY_PROTOCOL).toBe('https://');
		expect(() => 解析配置(创建环境({ PROXY_PROTOCOL: 'ftp://' }))).toThrow(/代理参数设置错误/);
	});

	it('ENVIRONMENT 只允许三个值', () => {
		for (const 环境 of ['production', 'staging', 'development']) {
			expect(解析配置(创建环境({ ENVIRONMENT: 环境 })).ENVIRONMENT).toBe(环境);
		}
		expect(() => 解析配置(创建环境({ ENVIRONMENT: 'test' }))).toThrow(/代理参数设置错误/);
	});

	it('整数参数：解析合法值，非法值回落默认', () => {
		expect(解析配置(创建环境({ TIMEOUT_SECONDS: '60', MAX_RETRIES: '5', RETRY_DELAY_MS: '0' }))).toMatchObject({
			TIMEOUT_SECONDS: 60,
			MAX_RETRIES: 5,
			RETRY_DELAY_MS: 0,
		});
		expect(解析配置(创建环境({ TIMEOUT_SECONDS: 'abc', MAX_RETRIES: '1.5', RETRY_DELAY_MS: '-1' }))).toMatchObject({
			TIMEOUT_SECONDS: 30,
			MAX_RETRIES: 3,
			RETRY_DELAY_MS: 500,
		});
		expect(解析配置(创建环境({ TIMEOUT_SECONDS: '0', MAX_RETRIES: '0', RETRY_DELAY_MS: '10' }))).toMatchObject({
			TIMEOUT_SECONDS: 30,
			MAX_RETRIES: 3,
			RETRY_DELAY_MS: 10,
		});
	});

	it('布尔参数支持 boolean 和字符串', () => {
		expect(解析配置(创建环境({ PROXY_REWRITE_JSON: true, PROXY_REWRITE_DATA_BLOCKS: 'TRUE', PROXY_INJECT_CLIENT_SCRIPT: '1', PROXY_INJECT_WORKER_SCRIPT: 'true' }))).toMatchObject({
			PROXY_REWRITE_JSON: true,
			PROXY_REWRITE_DATA_BLOCKS: true,
			PROXY_INJECT_CLIENT_SCRIPT: true,
			PROXY_INJECT_WORKER_SCRIPT: true,
		});
		expect(解析配置(创建环境({ PROXY_REWRITE_JSON: 'false', PROXY_REWRITE_DATA_BLOCKS: 'yes', PROXY_INJECT_CLIENT_SCRIPT: '0', PROXY_INJECT_WORKER_SCRIPT: '0' }))).toMatchObject({
			PROXY_REWRITE_JSON: false,
			PROXY_REWRITE_DATA_BLOCKS: false,
			PROXY_INJECT_CLIENT_SCRIPT: false,
			PROXY_INJECT_WORKER_SCRIPT: false,
		});
		expect(解析配置(创建环境({ PROXY_INJECT_CLIENT_SCRIPT: '' })).PROXY_INJECT_CLIENT_SCRIPT).toBe(true);
	});

	it('跳转域名映射的规范化', () => {
		const 配置 = 解析配置(
			创建环境({
				PROXY_REDIRECT_DOMAINS: {
					'  Key.Example.COM ': ' HTTPS://Target.Example.COM:8443/abc?x=1 ',
					'': 'ignored.example.com',
					' default-port.example.com ': 'other.example.com:443',
					' port80.example.com ': 'other2.example.com:80',
				},
			}),
		);
		expect(配置.PROXY_REDIRECT_DOMAINS).toEqual({
			'key.example.com': 'target.example.com:8443',
			'default-port.example.com': 'other.example.com',
			'port80.example.com': 'other2.example.com:80',
		});
	});

	it('跳转域名映射值不合法时报错并带出键和值', () => {
		try {
			解析配置(创建环境({ PROXY_REDIRECT_DOMAINS: { 'a.example.com': 'not a host!' } }));
			expect.unreachable();
		} catch (错误) {
			const 信息 = (错误 as Error).message;
			expect(信息).toContain('代理参数设置错误');
			expect(信息).toContain('a.example.com');
			expect(信息).toContain('not a host!');
		}
		expect(() => 解析配置(创建环境({ PROXY_REDIRECT_DOMAINS: { 'a.example.com': 'user@host.com' } }))).toThrow(/代理参数设置错误/);
	});

	it('新名称未设置或为空时回退旧名称 PROXY_DOMAINS', () => {
		expect(解析配置(创建环境({ PROXY_DOMAINS: { 'old.example.com': 'new.example.net' } })).PROXY_REDIRECT_DOMAINS).toEqual({
			'old.example.com': 'new.example.net',
		});
		expect(
			解析配置(创建环境({ PROXY_REDIRECT_DOMAINS: {}, PROXY_DOMAINS: { 'old.example.com': 'new.example.net' } })).PROXY_REDIRECT_DOMAINS,
		).toEqual({ 'old.example.com': 'new.example.net' });
		expect(
			解析配置(创建环境({ PROXY_REDIRECT_DOMAINS: { 'a.com': 'b.com' }, PROXY_DOMAINS: { 'old.com': 'new.com' } })).PROXY_REDIRECT_DOMAINS,
		).toEqual({ 'a.com': 'b.com' });
	});

	it('ALLOWED_PATH_HOSTS 包含主站与资源域名', () => {
		const 配置 = 解析配置(创建环境({ PROXY_HOSTNAME: 'Main.com', PROXY_RESOURCE_DOMAINS: ['A.com', 'B.com'] }));
		expect([...配置.ALLOWED_PATH_HOSTS].sort()).toEqual(['a.com', 'b.com', 'main.com']);
	});

	it('获取配置按 env 对象引用缓存', () => {
		const 环境 = 创建环境();
		expect(获取配置(环境)).toBe(获取配置(环境));
		expect(获取配置(创建环境())).not.toBe(获取配置(环境));
	});
});
