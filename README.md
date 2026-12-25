# cf-workers-proxy

运行在 Cloudflare Workers 上的网站反向代理，通过环境变量配置要代理的站点。

支持三种运行方式：通过 GitHub Actions 自动部署到 Cloudflare Workers、本地直接推送到 Cloudflare、以及 Docker 自托管（workerd）。

## 功能

- 只代理配置中允许的站点，不会被当作访问任意网站的开放代理
- 访问密码保护：浏览器登录页、`X-Proxy-Auth` 请求头、HTTP Basic 认证、HttpOnly 会话 Cookie
- 下载的文件、`git clone` 的内容、页面中展示的源码与源站一致
- 浏览器端脚本转发页面运行时动态发起的请求
- 上游超时、幂等请求重试、错误映射
- 静态资源缓存（Cloudflare 上生效）
- WebSocket 透传
- 字符集处理（GBK 等非 UTF-8 页面转换并修正声明）
- 跳转域名替换（只作用于可点击的链接）

## 工作原理

```
请求 → 读取配置 → 微信验证文件 → 鉴权 → 请求校验 → 解析目标地址
     → 缓存查找 → 请求上游（超时/重试）→ 处理响应头 → 重定向改写
     → 响应体改写（HTML/JS/CSS/SVG/可选 JSON）→ 注入浏览器端脚本 → 写缓存 → 返回
```

### 两种访问形式

| 形式 | 示例 | 对应的源站地址 |
| --- | --- | --- |
| 根路径形式 | `https://代理域名/user/repo` | `https://huggingface.co/user/repo` |
| 路径前缀形式 | `https://代理域名/https://资源域名/x.png` | `https://资源域名/x.png` |

### 地址改写的两层处理

1. **Worker 端**：改写响应头 `Location`、HTML 标签里的地址、`<script>`/`<style>` 内容、JS/CSS/SVG 整段文本；默认不改写 JSON。
2. **浏览器端脚本**：注入到 HTML 页面，改写运行时动态拼接的地址（`fetch`、`XMLHttpRequest`、`WebSocket`、元素属性等）。

## 快速开始

### 方式一：通过 GitHub 自动部署（推荐）

1. Fork 本仓库（或使用私有仓库）。
2. 在仓库的 Settings → Secrets and variables → Actions 中设置：
   - `CLOUDFLARE_API_TOKEN`：Cloudflare API 令牌；
   - `CLOUDFLARE_ACCOUNT_ID`：Cloudflare 账户 ID；
   - `PASSWORD`（可选）：访问密码，部署时会同步为 Worker 的密钥。
3. 为每个要代理的站点创建一个以 `cf-` 开头的分支，修改分支中的 `wrangler.jsonc`，例如：

   ```jsonc
   {
     "name": "hf-proxy",
     "main": "src/index.ts",
     "compatibility_date": "2025-12-09",
     "vars": {
       "PROXY_HOSTNAME": "huggingface.co",
       "PROXY_RESOURCE_DOMAINS": ["cdn-lfs.huggingface.co", "cdn-lfs-us-1.hf.co"]
     }
   }
   ```
4. 推送到 `cf-` 分支即自动部署。默认分支的更新会自动合并到各 `cf-` 分支并触发部署；有冲突时会创建 Pull Request。

日常更新：

| 操作 | 做法 |
| --- | --- |
| 修改某个站点的配置 | 修改对应的 `cf-` 分支的 `wrangler.jsonc` 并推送 |
| 更新代理代码 | 更新默认分支（Sync fork 或推送），自动合并并部署 |
| 新增站点 | 从默认分支新建 `cf-站点名` 分支并修改配置 |

### 方式二：本地直接推送到 Cloudflare

```bash
pnpm install --frozen-lockfile
pnpm exec wrangler login
pnpm exec wrangler deploy
```

本地开发：

```bash
pnpm exec wrangler dev
```

### 方式三：Docker 自托管

直接使用镜像：

```bash
docker run -d --name cf-workers-proxy -p 8080:8080 \
  -e PROXY_HOSTNAME=huggingface.co \
  -e PROXY_RESOURCE_DOMAINS='["cdn-lfs.huggingface.co"]' \
  ghcr.io/cxh1205/cf-workers-proxy:latest
```

镜像由 GitHub Actions 自动构建并推送到当前仓库对应的 GHCR：主仓库为 `ghcr.io/cxh1205/cf-workers-proxy`；Fork 仓库默认不会自动构建，设置仓库变量 `PUBLISH_IMAGE=true` 后即可构建并推送到 Fork 自己的 GHCR，不会写入主仓库镜像，也可以自行修改工作流中的镜像地址。

自行构建：

```bash
docker build -t cf-workers-proxy .
docker run -d -p 8080:8080 -e PROXY_HOSTNAME=huggingface.co cf-workers-proxy
```

## 配置项

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ENVIRONMENT` | 否 | `production` | `production`、`staging`、`development` |
| `PASSWORD` | 否 | `''` | 访问密码，为空时不启用鉴权 |
| `PROXY_HOSTNAME` | 是 | 无 | 主站域名 |
| `PROXY_PROTOCOL` | 否 | `https://` | `http://` 或 `https://` |
| `PROXY_RESOURCE_DOMAINS` | 否 | `[]` | 允许用路径前缀形式访问的主机 |
| `PROXY_REDIRECT_DOMAINS` | 否 | `{}` | 跳转域名替换映射（只作用于 `<a>`/`<area>` 的 `href`） |
| `PROXY_DOMAINS` | 否 | 无 | 旧名称，仅为兼容保留 |
| `WECHAT_CHECK_FILE_NAME` | 否 | 无 | 微信验证文件名 |
| `WECHAT_CHECK_FILE_CONTENT` | 否 | 无 | 微信验证文件内容 |
| `WECHAT_CHECK_FILE_MODIFY_TIME` | 否 | 无 | 微信验证文件 Last-Modified |
| `TIMEOUT_SECONDS` | 否 | `30` | 等待上游的最长时间（秒） |
| `MAX_RETRIES` | 否 | `3` | 幂等请求的最大尝试次数 |
| `RETRY_DELAY_MS` | 否 | `500` | 重试间隔基数（毫秒） |
| `PROXY_REWRITE_JSON` | 否 | `false` | 是否改写 JSON 接口响应中的地址 |
| `PROXY_REWRITE_DATA_BLOCKS` | 否 | `false` | 是否改写页内数据块中的地址 |
| `PROXY_INJECT_CLIENT_SCRIPT` | 否 | `true` | 是否向 HTML 注入浏览器端脚本 |
| `PROXY_INJECT_WORKER_SCRIPT` | 否 | `false` | 是否向 JavaScript 响应注入浏览器端脚本，用于覆盖 Web Worker 等独立作用域 |

## 域名统计脚本

`tools/域名统计.user.js` 是一个用户脚本，可以用 Tampermonkey / Violentmonkey 加载，或直接粘贴到浏览器控制台运行。打开目标网站后，页面右下角的面板会列出当前网站的子域名和其他主机，点击按钮可以把主机列表复制为 JSON 数组，直接填入 `PROXY_RESOURCE_DOMAINS`。

## 访问密码

- 浏览器直接访问：跳转到登录页，输入密码后 30 天内免登录。
- curl：

  ```bash
  curl -H "X-Proxy-Auth: 你的密码" https://代理域名/
  curl -u any:你的密码 https://代理域名/
  ```
- git：

  ```bash
  git clone https://any:你的密码@代理域名/user/repo.git
  ```

## 安全措施

- 只允许代理配置中的主站和资源域名
- 密码比较使用摘要后逐字节异或
- 会话 Cookie 为 HttpOnly、SameSite=Lax 的签名令牌，不保存明文密码
- 访问密码不会被转发给源站
- 登录失败限流（同一客户端 10 分钟 10 次）
- 响应头删除 CSP、HSTS、NEL 等安全相关头，`Set-Cookie` 去掉 `Domain`
- 登录跳转目标只允许站内路径

## 可靠性保障

- 上游请求超时返回 408，连接失败返回 502
- 不带请求体的 GET、HEAD、OPTIONS 在 5xx、429 或网络错误时重试，间隔线性递增
- 静态资源缓存：按 `Cache-Control` 或扩展名缓存，最长 7 天，请求带凭据或 Cookie 时跳过
- WebSocket（101）透传
- 异常统一返回 500，不暴露错误细节

## 已知限制

- 源站看到的请求来自 Cloudflare 或自托管服务器的出口 IP
- 子域名需要逐个加入 `PROXY_RESOURCE_DOMAINS`
- 路径前缀形式页面中以 `/` 开头的地址不会被改写
- 页面脚本用主机名拼出来的地址、`innerHTML` 拼接的元素无法处理
- 改写后的页面中资源地址指向代理域名，浏览器端脚本替换了 `fetch` 等函数，页面脚本可以察觉
- 登录限流只在单个实例内存中生效
- 带人机验证的页面可能无法通过

## 开发

```bash
pnpm install --frozen-lockfile
pnpm exec tsc --noEmit -p tsconfig.json
pnpm exec tsc --noEmit -p test/tsconfig.json
pnpm exec vitest run
pnpm exec wrangler deploy --dry-run --outdir dist-check --name proxy
```

目录结构：

```
src/
  index.ts          入口与请求处理流程
  config.ts         配置解析
  auth.ts           鉴权、会话令牌、登录页、登录限流
  rewrite.ts        地址解析与改写、HTML 改写、字符集
  client-script.ts  浏览器端请求转发脚本
  headers.ts        请求头与响应头处理
  upstream.ts       上游请求（超时、重试）
  cache.ts          静态资源缓存
test/               单元测试
tools/域名统计.user.js
docs/需求文档.md
config.capnp        workerd 自托管配置
```

## 许可证

本项目使用 [MITNC-1.0（MIT + NO CLAUDE License）](LICENSE)，项目已从 GPL-3.0 更改为该许可证。
