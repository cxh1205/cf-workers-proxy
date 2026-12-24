// ==UserScript==
// @name         cf-workers-proxy 域名统计
// @namespace    https://github.com/cxh1205/cf-workers-proxy
// @version      1.0.0
// @description  统计当前网站依赖哪些域名，结果可直接作为 PROXY_RESOURCE_DOMAINS 配置
// @match        *://*/*
// @run-at       document-start
// @grant        none
// ==/UserScript==

(function () {
	'use strict';

	var 存储键 = 'cf-workers-proxy:hosts';
	var 属性列表 = ['src', 'href', 'srcset', 'imagesrcset', 'poster', 'data', 'action', 'ping'];

	function 读取记录() {
		try {
			var 原始 = localStorage.getItem(存储键);
			if (!原始) return {};
			var 数据 = JSON.parse(原始);
			if (数据 && typeof 数据 === 'object') return 数据;
		} catch (错误) {}
		return {};
	}

	var 记录表 = 读取记录();
	var 保存计时器 = null;

	function 保存() {
		if (保存计时器) return;
		保存计时器 = setTimeout(function () {
			保存计时器 = null;
			try {
				localStorage.setItem(存储键, JSON.stringify(记录表));
			} catch (错误) {}
		}, 300);
	}

	function 提取主机(地址) {
		if (typeof 地址 !== 'string') return null;
		var 文本 = 地址.trim();
		if (!文本) return null;
		if (/^(data|blob):/i.test(文本)) return null;
		try {
			var url = new URL(文本, location.href);
			if (url.protocol === 'data:' || url.protocol === 'blob:') return null;
			if (url.hostname) return url.hostname.toLowerCase();
		} catch (错误) {}
		return null;
	}

	function 添加主机(主机, 类型) {
		if (!主机) return;
		主机 = 主机.toLowerCase();
		if (!记录表[主机]) 记录表[主机] = { 次数: 0, 类型: {} };
		var 项 = 记录表[主机];
		项.次数 += 1;
		var 类别 = 类型 || 'other';
		项.类型[类别] = (项.类型[类别] || 0) + 1;
		保存();
	}

	// 1. 资源请求
	function 处理资源条目(列表) {
		for (var i = 0; i < 列表.length; i++) {
			var 条目 = 列表[i];
			if (!条目 || typeof 条目.name !== 'string') continue;
			var 主机 = 提取主机(条目.name);
			if (主机) 添加主机(主机, 条目.initiatorType || 'other');
		}
	}

	try {
		if (typeof PerformanceObserver === 'function') {
			var 观察器 = new PerformanceObserver(function (列表) {
				处理资源条目(列表.getEntries());
			});
			观察器.observe({ type: 'resource', buffered: true });
		}
	} catch (错误) {}

	try {
		if (typeof performance !== 'undefined' && performance.getEntriesByType) {
			处理资源条目(performance.getEntriesByType('resource') || []);
		}
	} catch (错误) {}

	// 2. WebSocket
	try {
		var 原WebSocket = window.WebSocket;
		if (typeof 原WebSocket === 'function') {
			window.WebSocket = new Proxy(原WebSocket, {
				construct: function (目标, 参数, 新目标) {
					try {
						if (参数.length > 0 && typeof 参数[0] === 'string') {
							var 主机 = 提取主机(参数[0]);
							if (主机) 添加主机(主机, 'websocket');
						}
					} catch (错误) {}
					return Reflect.construct(目标, 参数, 新目标);
				}
			});
		}
	} catch (错误) {}

	// 3. DOM 属性
	function 处理属性(元素, 属性名) {
		if (!元素 || !元素.getAttribute) return;
		var 名 = String(属性名).toLowerCase();
		if (属性列表.indexOf(名) === -1) return;
		var 值 = 元素.getAttribute(名);
		if (typeof 值 !== 'string' || !值) return;
		if (名 === 'srcset' || 名 === 'imagesrcset') {
			var 片段 = 值.split(',');
			for (var i = 0; i < 片段.length; i++) {
				var 地址 = 片段[i].trim().split(/\s+/)[0];
				var 主机 = 提取主机(地址);
				if (主机) 添加主机(主机, 'dom:' + 名);
			}
			return;
		}
		var 主机 = 提取主机(值);
		if (主机) 添加主机(主机, 'dom:' + 名);
	}

	function 扫描子树(节点) {
		if (!节点 || 节点.nodeType !== 1) return;
		for (var i = 0; i < 属性列表.length; i++) {
			if (节点.hasAttribute && 节点.hasAttribute(属性列表[i])) 处理属性(节点, 属性列表[i]);
		}
		if (节点.querySelectorAll) {
			var 选择器 = 属性列表.map(function (名) { return '[' + 名 + ']'; }).join(',');
			var 子节点 = 节点.querySelectorAll(选择器);
			for (var j = 0; j < 子节点.length; j++) {
				for (var k = 0; k < 属性列表.length; k++) {
					if (子节点[j].hasAttribute(属性列表[k])) 处理属性(子节点[j], 属性列表[k]);
				}
			}
		}
	}

	function 启动DOM观察() {
		try {
			扫描子树(document.documentElement);
			var 观察器 = new MutationObserver(function (变化列表) {
				for (var i = 0; i < 变化列表.length; i++) {
					var 变化 = 变化列表[i];
					if (变化.type === 'attributes') {
						处理属性(变化.target, 变化.attributeName);
					} else if (变化.type === 'childList') {
						for (var j = 0; j < 变化.addedNodes.length; j++) 扫描子树(变化.addedNodes[j]);
					}
				}
			});
			观察器.observe(document.documentElement, {
				subtree: true,
				childList: true,
				attributes: true,
				attributeFilter: 属性列表
			});
		} catch (错误) {
			setTimeout(启动DOM观察, 50);
		}
	}
	if (document.documentElement) 启动DOM观察();
	else document.addEventListener('DOMContentLoaded', 启动DOM观察, { once: true });

	// 面板
	function 估算主域名() {
		var 部分 = location.hostname.toLowerCase().split('.');
		if (部分.length <= 2) return location.hostname.toLowerCase();
		var 倒数第二 = 部分[部分.length - 2];
		if (['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'].indexOf(倒数第二) !== -1 && 部分.length >= 3) {
			return 部分.slice(-3).join('.');
		}
		return 部分.slice(-2).join('.');
	}

	function 是子域名(主机, 主域名) {
		return 主机 === 主域名 || 主机.endsWith('.' + 主域名);
	}

	function 创建按钮(文字, 点击) {
		var 按钮 = document.createElement('button');
		按钮.textContent = 文字;
		按钮.type = 'button';
		按钮.style.cssText = 'margin:2px;padding:2px 6px;font-size:12px;cursor:pointer;border:1px solid #888;border-radius:3px;background:#fff;color:#222;';
		按钮.addEventListener('click', function (事件) {
			事件.stopPropagation();
			点击();
			});
		return 按钮;
	}

	function 复制文本(文本) {
		if (navigator.clipboard && navigator.clipboard.writeText) {
			return navigator.clipboard.writeText(文本).catch(function () {});
		}
		try {
			var 输入框 = document.createElement('textarea');
			输入框.value = 文本;
			document.body.appendChild(输入框);
			输入框.select();
			document.execCommand('copy');
			document.body.removeChild(输入框);
		} catch (错误) {}
	}

	var 面板 = null;
	var 内容容器 = null;
	var 收起状态 = false;

	function 获取子域名列表() {
		var 主域名 = 估算主域名();
		return Object.keys(记录表).filter(function (主机) { return 是子域名(主机, 主域名); }).sort();
	}

	function 渲染面板() {
		if (!面板) return;
		var 主域名 = 估算主域名();
		var 全部主机 = Object.keys(记录表).sort();
		var 子域名 = 全部主机.filter(function (主机) { return 是子域名(主机, 主域名); });
		var 其他 = 全部主机.filter(function (主机) { return !是子域名(主机, 主域名); });
		内容容器.textContent = '';

		function 添加分组(标题, 列表) {
			var 标题元素 = document.createElement('div');
			标题元素.textContent = 标题 + '（' + 列表.length + '）';
			标题元素.style.cssText = 'font-weight:bold;margin:4px 0;';
			内容容器.appendChild(标题元素);
			if (列表.length === 0) {
				var 空 = document.createElement('div');
				空.textContent = '（无）';
				空.style.cssText = 'opacity:0.6;';
				内容容器.appendChild(空);
				return;
			}
			for (var i = 0; i < 列表.length; i++) {
				var 主机 = 列表[i];
				var 项 = 记录表[主机] || { 次数: 0, 类型: {} };
				var 行 = document.createElement('div');
				var 类型文本 = Object.keys(项.类型 || {}).map(function (键) { return 键 + '×' + 项.类型[键]; }).join(' ');
				行.textContent = 主机 + '  [' + 项.次数 + ']  ' + 类型文本;
				行.style.cssText = 'word-break:break-all;margin:1px 0;';
				内容容器.appendChild(行);
			}
		}

		if (!收起状态) {
			添加分组('当前网站的子域名', 子域名);
			添加分组('其他主机', 其他);
		}
	}

	function 创建面板() {
		if (面板 || !document.body) return;
		面板 = document.createElement('div');
		面板.style.cssText = [
			'position:fixed', 'right:12px', 'bottom:12px', 'z-index:2147483647',
			'max-width:360px', 'max-height:50vh', 'overflow:auto',
			'background:rgba(255,255,255,0.97)', 'color:#222', 'font:12px/1.5 monospace',
			'border:1px solid #888', 'border-radius:6px', 'padding:6px', 'box-shadow:0 2px 8px rgba(0,0,0,0.3)'
		].join(';');

		var 标题栏 = document.createElement('div');
		标题栏.style.cssText = 'display:flex;align-items:center;justify-content:space-between;margin-bottom:4px;';
		var 标题文字 = document.createElement('span');
		标题文字.textContent = '域名统计';
		标题文字.style.fontWeight = 'bold';
		标题栏.appendChild(标题文字);

		var 按钮栏 = document.createElement('div');
		var 收起按钮 = 创建按钮('收起', function () {
			收起状态 = !收起状态;
			收起按钮.textContent = 收起状态 ? '展开' : '收起';
			渲染面板();
		});
		var 清空按钮 = 创建按钮('清空', function () {
			if (!confirm('清空所有已记录的域名统计？')) return;
			记录表 = {};
			try { localStorage.removeItem(存储键); } catch (错误) {}
			渲染面板();
		});
		var 复制子域名按钮 = 创建按钮('复制子域名配置', function () {
			复制文本(JSON.stringify(获取子域名列表(), null, 2));
		});
		var 复制全部按钮 = 创建按钮('复制全部主机配置', function () {
			复制文本(JSON.stringify(Object.keys(记录表).sort(), null, 2));
		});
		按钮栏.appendChild(收起按钮);
		按钮栏.appendChild(清空按钮);
		按钮栏.appendChild(复制子域名按钮);
		按钮栏.appendChild(复制全部按钮);
		标题栏.appendChild(按钮栏);
		面板.appendChild(标题栏);

		内容容器 = document.createElement('div');
		面板.appendChild(内容容器);
		document.body.appendChild(面板);
		渲染面板();
		setInterval(function () {
			if (!document.body.contains(面板)) document.body.appendChild(面板);
			渲染面板();
		}, 2000);
	}

	if (document.body) 创建面板();
	else document.addEventListener('DOMContentLoaded', 创建面板, { once: true });
})();
