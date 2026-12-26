---
title: "反射 CORS Origin 并允许凭据"
description: "将 $http_origin 原样写入 Access-Control-Allow-Origin 并允许凭据，会让任何网站读取用户数据。请改用 map 白名单。"
---

# 反射 CORS Origin 并允许凭据

_Gixy 检查 ID：`cors_reflected_origin`_


此检查报告这样的配置：把请求中的任意 `Origin` 原样返回，同时允许携带凭据。已登录的访客只要打开任意网站，该网站就能以访客的 cookie 读取您的响应。

- 严重程度：高
- 指令：`add_header`、`more_set_headers`

## 错误示例

```nginx
location /api/ {
    add_header Access-Control-Allow-Origin $http_origin always;
    add_header Access-Control-Allow-Credentials true always;
}
```

浏览器不接受 `Access-Control-Allow-Origin: *` 与凭据同时使用。返回 `$http_origin` 可以绕过这一限制，但等于信任所有网站。

此检查也会跟踪经过 `set` 和 `map` 的值。如果 `map` 的 `default` 是 `$http_origin`，同样对所有网站开放。

--8<-- "zh/snippets/amplify-cta.md"

## 正确示例

列出受信任的来源，并将默认值留空。NGINX 不会发送值为空的响应头。

```nginx
map $http_origin $cors_origin {
    default                     "";
    "https://app.example.com"   $http_origin;
    "https://admin.example.com" $http_origin;
}

server {
    location /api/ {
        add_header Access-Control-Allow-Origin $cors_origin always;
        add_header Access-Control-Allow-Credentials true always;
        add_header Vary Origin always;
    }
}
```

`Vary: Origin` 可防止共享缓存把一个网站的响应返回给另一个网站。

如果响应对所有人都相同且不需要 cookie，请使用 `Access-Control-Allow-Origin *` 并删除 `Access-Control-Allow-Credentials`。

## 不会报告的情况

- 已先通过 `if ($http_origin ~ ...)` 或 `map` 白名单验证的来源。这些模式由 [`origins`](origins.md) 检查分析。
- 没有 `Access-Control-Allow-Credentials: true` 的反射来源。
- 由 NGINX 后端应用设置的响应头，Gixy 无法看到。
