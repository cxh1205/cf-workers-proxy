import type { ProxyConfig } from './config';

/** 返回浏览器端请求转发脚本的源码 */
export function 生成客户端脚本(配置: ProxyConfig): string {
	const 规则 = {
		主站: 配置.PROXY_HOSTNAME,
		主站协议: 配置.PROXY_PROTOCOL.replace(/\/+$/, ''),
		路径主机: 配置.PROXY_RESOURCE_DOMAINS,
		域名映射: 配置.PROXY_REDIRECT_DOMAINS,
	};
	const 规则JSON = JSON.stringify(规则).replace(/</g, '\\u003c');
	return 脚本模板.replace('__PROXY_RULES_JSON__', 规则JSON);
}

const 脚本模板 = `(function () {
	'use strict';
	if (globalThis.__proxyClientInstalled) return;
	globalThis.__proxyClientInstalled = true;
	var 规则 = __PROXY_RULES_JSON__;
	var 代理源 = location.origin;
	var 主站 = 规则.主站;
	var 主站协议 = 规则.主站协议;
	var 路径主机 = 规则.路径主机 || [];
	var 域名映射 = 规则.域名映射 || {};

	function 计算页面目标地址() {
		var 路径 = location.pathname || '';
		if (!/^\\/https?(?::|%3a)/i.test(路径)) return null;
		var 原始 = 路径.slice(1);
		if (!/^https?:\\/\\//i.test(原始)) {
			try {
				原始 = decodeURIComponent(原始);
			} catch (错误) {
				return null;
			}
		}
		return 原始;
	}

	var 页面目标地址 = 计算页面目标地址();
	var 相对地址基准 = 页面目标地址 || 主站协议 + '//' + 主站;

	function 转发地址(原始地址) {
		if (typeof 原始地址 !== 'string' || 原始地址 === '') return null;
		if (原始地址 === 代理源 || 原始地址.indexOf(代理源 + '/') === 0) return null;
		var 地址 = null;
		try {
			地址 = new URL(原始地址);
		} catch (错误) {
			地址 = null;
		}
		if (地址 === null) {
			if (页面目标地址 === null && 原始地址.indexOf('//') !== 0) return null;
			try {
				地址 = new URL(原始地址, 相对地址基准);
			} catch (错误) {
				return null;
			}
		}
		var 主机 = 地址.host.toLowerCase();
		if (主机 === 主站) {
			var 前缀 = 代理源;
			if (地址.protocol === 'ws:' || 地址.protocol === 'wss:') 前缀 = 代理源.replace(/^http/, 'ws');
			return 前缀 + 地址.pathname + 地址.search + 地址.hash;
		}
		if (路径主机.indexOf(主机) !== -1) {
			return 代理源 + '/' + 地址.href;
		}
		return null;
	}

	function 替换链接中的域名(地址) {
		if (typeof 地址 !== 'string' || 地址 === '') return null;
		var 是协议相对 = 地址.indexOf('//') === 0;
		var 待解析 = 是协议相对 ? 'https:' + 地址 : 地址;
		var 解析结果;
		try {
			解析结果 = new URL(待解析);
		} catch (错误) {
			return null;
		}
		if (解析结果.protocol !== 'http:' && 解析结果.protocol !== 'https:') return null;
		var 键 = 解析结果.host.toLowerCase();
		if (!Object.prototype.hasOwnProperty.call(域名映射, 键)) return null;
		解析结果.host = 域名映射[键];
		var 输出 = 解析结果.href;
		if (是协议相对) 输出 = 输出.replace(/^https:/, '');
		return 输出;
	}

	function 转发srcset(原始值) {
		if (typeof 原始值 !== 'string' || 原始值 === '') return null;
		var 有改动 = false;
		var 结果 = 原始值.split(',').map(function (项) {
			var 匹配 = /^(\\s*)(\\S+)([\\s\\S]*)$/.exec(项);
			if (!匹配) return 项;
			var 新地址 = 转发地址(匹配[2]);
			if (新地址 === null) return 项;
			有改动 = true;
			return 匹配[1] + 新地址 + 匹配[3];
		}).join(',');
		return 有改动 ? 结果 : null;
	}

	var 普通属性 = { src: 1, href: 1, action: 1, formaction: 1, poster: 1, data: 1, ping: 1 };
	var srcset属性 = { srcset: 1, imagesrcset: 1 };
	var 待处理属性 = { src: 1, href: 1, action: 1, formaction: 1, poster: 1, data: 1, ping: 1, srcset: 1, imagesrcset: 1 };

	function 转发属性值(名称, 值) {
		var 名 = String(名称).toLowerCase();
		if (srcset属性[名] === 1) return 转发srcset(值);
		if (普通属性[名] === 1) return 转发地址(值);
		return null;
	}

	if (typeof Element !== 'undefined' && Element.prototype) {
		var 原setAttribute = Element.prototype.setAttribute;
		if (typeof 原setAttribute === 'function') {
			Element.prototype.setAttribute = function (名称, 值) {
				if (typeof 名称 === 'string' && typeof 值 === 'string' && 待处理属性[名称.toLowerCase()] === 1) {
					var 新值 = 转发属性值(名称, 值);
					if (新值 !== null) 值 = 新值;
				}
				return 原setAttribute.call(this, 名称, 值);
			};
		}
		var 原setAttributeNS = Element.prototype.setAttributeNS;
		if (typeof 原setAttributeNS === 'function') {
			Element.prototype.setAttributeNS = function (命名空间, 名称, 值) {
				if (typeof 名称 === 'string' && typeof 值 === 'string' && 待处理属性[名称.toLowerCase()] === 1) {
					var 新值 = 转发属性值(名称, 值);
					if (新值 !== null) 值 = 新值;
				}
				return 原setAttributeNS.call(this, 命名空间, 名称, 值);
			};
		}
	}

	function 查找属性描述符(原型, 属性) {
		while (原型) {
			var 描述符 = Object.getOwnPropertyDescriptor(原型, 属性);
			if (描述符) return 描述符;
			原型 = Object.getPrototypeOf(原型);
		}
		return null;
	}

	var 元素属性列表 = [
		['HTMLImageElement', ['src', 'srcset']],
		['HTMLSourceElement', ['src', 'srcset']],
		['HTMLScriptElement', ['src']],
		['HTMLLinkElement', ['href']],
		['HTMLIFrameElement', ['src']],
		['HTMLMediaElement', ['src']],
		['HTMLTrackElement', ['src']],
		['HTMLVideoElement', ['poster']],
		['HTMLObjectElement', ['data']],
		['HTMLEmbedElement', ['src']],
		['HTMLInputElement', ['src', 'formaction']],
		['HTMLButtonElement', ['formaction']],
		['HTMLFormElement', ['action']],
		['HTMLAnchorElement', ['href', 'ping']],
		['HTMLAreaElement', ['href']],
		['HTMLBaseElement', ['href']]
	];

	if (typeof window !== 'undefined') 元素属性列表.forEach(function (条目) {
		var 构造 = window[条目[0]];
		if (typeof 构造 !== 'function' || !构造.prototype) return;
		条目[1].forEach(function (属性) {
			var 描述符 = 查找属性描述符(构造.prototype, 属性);
			if (!描述符 || typeof 描述符.set !== 'function' || !描述符.configurable) return;
			var 原setter = 描述符.set;
			try {
				Object.defineProperty(构造.prototype, 属性, {
					configurable: true,
					enumerable: 描述符.enumerable,
					get: 描述符.get,
					set: function (值) {
						if (typeof 值 === 'string') {
							var 新值 = 转发属性值(属性, 值);
							if (新值 !== null) 值 = 新值;
						}
						return 原setter.call(this, 值);
					}
				});
			} catch (错误) {}
		});
	});

	if (typeof document !== 'undefined' && document.addEventListener) {
		var 处理链接事件 = function (事件) {
			var 节点 = 事件.target;
			while (节点 && 节点.nodeType === 1) {
				var 标签名 = 节点.nodeName ? 节点.nodeName.toLowerCase() : '';
				if ((标签名 === 'a' || 标签名 === 'area') && 节点.hasAttribute && 节点.hasAttribute('href')) {
					var 原值 = 节点.getAttribute('href');
					if (typeof 原值 === 'string') {
						var 新值 = 转发地址(原值);
						if (新值 === null) 新值 = 替换链接中的域名(原值);
						if (新值 !== null) {
							if (typeof 原setAttribute === 'function') 原setAttribute.call(节点, 'href', 新值);
							else 节点.setAttribute('href', 新值);
						}
					}
					break;
				}
				节点 = 节点.parentNode;
			}
		};
		['mousedown', 'click', 'contextmenu'].forEach(function (类型) {
			document.addEventListener(类型, 处理链接事件, true);
		});

		document.addEventListener('submit', function (事件) {
			var 表单 = 事件.target;
			if (!表单 || !表单.getAttribute) return;
			var 原值 = 表单.getAttribute('action');
			if (typeof 原值 !== 'string') return;
			var 新值 = 转发地址(原值);
			if (新值 !== null) {
				if (typeof 原setAttribute === 'function') 原setAttribute.call(表单, 'action', 新值);
				else 表单.setAttribute('action', 新值);
			}
		}, true);
	}

	if (typeof globalThis.fetch === 'function') {
		var 原fetch = globalThis.fetch;
		globalThis.fetch = function (输入, 初始化) {
			try {
				var 原地址 = typeof Request !== 'undefined' && 输入 instanceof Request ? 输入.url : String(输入);
				var 新地址 = 转发地址(原地址);
				if (新地址 !== null) {
					if (typeof Request !== 'undefined' && 输入 instanceof Request) 输入 = new Request(新地址, 输入);
					else 输入 = 新地址;
				}
			} catch (错误) {}
			return 原fetch.call(this, 输入, 初始化);
		};
	}

	if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype && typeof XMLHttpRequest.prototype.open === 'function') {
		var 原XHROpen = XMLHttpRequest.prototype.open;
		XMLHttpRequest.prototype.open = function (方法, 地址) {
			var 参数 = Array.prototype.slice.call(arguments);
			if (typeof 地址 === 'string') {
				var 新地址 = 转发地址(地址);
				if (新地址 !== null) 参数[1] = 新地址;
			}
			return 原XHROpen.apply(this, 参数);
		};
	}

	if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
		var 原sendBeacon = navigator.sendBeacon;
		navigator.sendBeacon = function (地址, 数据) {
			if (typeof 地址 === 'string') {
				var 新地址 = 转发地址(地址);
				if (新地址 !== null) 地址 = 新地址;
			}
			return 原sendBeacon.call(navigator, 地址, 数据);
		};
	}

	if (typeof globalThis.open === 'function') {
		var 原open = globalThis.open;
		globalThis.open = function (地址) {
			var 参数 = Array.prototype.slice.call(arguments);
			if (typeof 地址 === 'string') {
				var 新地址 = 转发地址(地址);
				if (新地址 !== null) 参数[0] = 新地址;
			}
			return 原open.apply(this, 参数);
		};
	}

	if (typeof Location !== 'undefined' && Location.prototype) {
		['assign', 'replace'].forEach(function (名称) {
			var 描述符 = Object.getOwnPropertyDescriptor(Location.prototype, 名称);
			if (!描述符 || !描述符.configurable || typeof 描述符.value !== 'function') return;
			var 原函数 = 描述符.value;
			try {
				Object.defineProperty(Location.prototype, 名称, {
					configurable: true,
					enumerable: 描述符.enumerable,
					writable: 描述符.writable,
					value: function (地址) {
						var 参数 = Array.prototype.slice.call(arguments);
						if (typeof 地址 === 'string') {
							var 新地址 = 转发地址(地址);
							if (新地址 !== null) 参数[0] = 新地址;
						}
						return 原函数.apply(this, 参数);
					}
				});
			} catch (错误) {}
		});
	}

	['WebSocket', 'EventSource', 'Worker'].forEach(function (名称) {
		var 构造 = globalThis[名称];
		if (typeof 构造 !== 'function') return;
		try {
			globalThis[名称] = new Proxy(构造, {
				construct: function (目标, 参数, 新目标) {
					if (参数.length > 0 && typeof 参数[0] === 'string') {
						var 新地址 = 转发地址(参数[0]);
						if (新地址 !== null) {
							参数 = Array.prototype.slice.call(参数);
							参数[0] = 新地址;
						}
					}
					return Reflect.construct(目标, 参数, 新目标);
				}
			});
		} catch (错误) {}
	});
})();`;

/** 把浏览器端脚本注入 HTML */
export function 注入客户端脚本(html: string, 配置: ProxyConfig): string {
	const 脚本标签 = '<script data-proxy-inject>' + 生成客户端脚本(配置) + '</script>';
	let 位置 = 查找开始标签结束位置(html, 'head');
	if (位置 === -1) 位置 = 查找开始标签结束位置(html, 'html');
	if (位置 === -1) 位置 = 查找开始标签结束位置(html, 'body');
	if (位置 === -1) {
		const doctype = /^\s*<!doctype\b[^>]*>/i.exec(html);
		if (doctype) 位置 = doctype[0].length;
	}
	if (位置 === -1) 位置 = 0;
	return html.slice(0, 位置) + 脚本标签 + html.slice(位置);
}

/** 把客户端脚本注入 JavaScript 响应开头，用于 Web Worker 等独立作用域 */
export function 注入JavaScript客户端脚本(js: string, 配置: ProxyConfig): string {
	const 脚本 = 生成客户端脚本(配置);
	const 指令匹配 = /^(\s*(?:\/\/[^\n]*(?:\n|$)|\/\*[\s\S]*?\*\/\s*)*['"]use strict['"]\s*;?)/.exec(js);
	if (指令匹配) return 指令匹配[0] + 脚本 + js.slice(指令匹配[0].length);
	return 脚本 + js;
}

function 查找开始标签结束位置(html: string, 标签名: string): number {
	const 正则 = new RegExp('<' + 标签名 + '(?=[\\s/>])', 'i');
	const 匹配 = 正则.exec(html);
	if (!匹配) return -1;
	const 结束 = 查找标签结束位置(html, 匹配.index + 匹配[0].length);
	return 结束 === -1 ? -1 : 结束 + 1;
}

function 查找标签结束位置(html: string, 起始: number): number {
	let i = 起始;
	while (i < html.length) {
		const 字符 = html[i];
		if (字符 === '"' || 字符 === "'") {
			const 结束 = html.indexOf(字符, i + 1);
			if (结束 === -1) return -1;
			i = 结束 + 1;
			continue;
		}
		if (字符 === '>') return i;
		i++;
	}
	return -1;
}
