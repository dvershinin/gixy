---
title: "从 HTTPS 重定向到 HTTP"
description: "将 HTTPS 访客重定向到 http:// 地址会在网络上暴露其下一个请求。请将重定向指向 https://。"
---

# 从 HTTPS 重定向到 HTTP

_Gixy 检查 ID：`https_downgrade_redirect`_


此检查报告接受 HTTPS 却重定向到 `http://` 地址的服务器。访客的下一个请求将不加密传输，网络路径上的任何人都可以读取或篡改，即使网站随后又把访客送回 HTTPS。

- 严重程度：中
- 指令：`return`、`rewrite`

## 错误示例

```nginx
server {
    listen 443 ssl;
    server_name example.com;

    return 301 http://www.example.com$request_uri;
}
```

同时监听 80 和 443 端口的服务器也是如此：其 HTTPS 访客同样会被重定向到 HTTP。

--8<-- "zh/snippets/amplify-cta.md"

## 正确示例

```nginx
server {
    listen 443 ssl;
    server_name example.com;

    return 301 https://www.example.com$request_uri;
}
```

## 不会报告的情况

- 只有普通 HTTP 请求才能到达的重定向，例如 `if ($scheme = http)` 内的重定向。
- 保持访客协议的 `$scheme://` 目标。
- `localhost`、环回地址和 `.onion` 主机。
- 位于终止 TLS 的负载均衡器之后的服务器，因为其配置中只能看到普通 HTTP。
