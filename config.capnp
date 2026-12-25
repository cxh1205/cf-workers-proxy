using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "main", worker = .proxyWorker),
  ],

  sockets = [
    # 容器内固定监听 8080，与 Dockerfile 的 EXPOSE / HEALTHCHECK 及宿主机端口映射配合
    ( name = "http", address = "*:8080", http = (), service = "main" )
  ]
);

const proxyWorker :Workerd.Worker = (
  compatibilityDate = "2025-12-09",
  globalOutbound = "internet",

  modules = [
    (name = "worker", esModule = embed "dist/index.js")
  ],

  bindings = [
    (name = "ENVIRONMENT", text = "production"),
    (name = "PASSWORD", fromEnvironment = "PASSWORD"),
    (name = "PROXY_HOSTNAME", fromEnvironment = "PROXY_HOSTNAME"),
    (name = "PROXY_PROTOCOL", fromEnvironment = "PROXY_PROTOCOL"),
    (name = "PROXY_RESOURCE_DOMAINS", fromEnvironment = "PROXY_RESOURCE_DOMAINS"),
    (name = "PROXY_REDIRECT_DOMAINS", fromEnvironment = "PROXY_REDIRECT_DOMAINS"),
    (name = "PROXY_DOMAINS", fromEnvironment = "PROXY_DOMAINS"),
    (name = "WECHAT_CHECK_FILE_NAME", fromEnvironment = "WECHAT_CHECK_FILE_NAME"),
    (name = "WECHAT_CHECK_FILE_CONTENT", fromEnvironment = "WECHAT_CHECK_FILE_CONTENT"),
    (name = "WECHAT_CHECK_FILE_MODIFY_TIME", fromEnvironment = "WECHAT_CHECK_FILE_MODIFY_TIME"),
    (name = "TIMEOUT_SECONDS", fromEnvironment = "TIMEOUT_SECONDS"),
    (name = "MAX_RETRIES", fromEnvironment = "MAX_RETRIES"),
    (name = "RETRY_DELAY_MS", fromEnvironment = "RETRY_DELAY_MS"),
    (name = "PROXY_REWRITE_JSON", fromEnvironment = "PROXY_REWRITE_JSON"),
    (name = "PROXY_REWRITE_DATA_BLOCKS", fromEnvironment = "PROXY_REWRITE_DATA_BLOCKS"),
    (name = "PROXY_INJECT_CLIENT_SCRIPT", fromEnvironment = "PROXY_INJECT_CLIENT_SCRIPT"),
    (name = "PROXY_INJECT_WORKER_SCRIPT", fromEnvironment = "PROXY_INJECT_WORKER_SCRIPT")
  ]
);
