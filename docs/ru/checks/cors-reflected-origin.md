---
title: "Отражение Origin в CORS вместе с credentials"
description: "Если возвращать $http_origin в Access-Control-Allow-Origin с разрешёнными credentials, любой сайт прочитает данные ваших пользователей. Используйте список в map."
---

# Отражение Origin в CORS вместе с credentials

_Идентификатор проверки Gixy: `cors_reflected_origin`_


Проверка находит конфигурации, которые возвращают любой `Origin` из запроса и при этом разрешают передачу учётных данных. Тогда любой сайт, открытый авторизованным посетителем, может читать ваши ответы с cookie этого посетителя.

- Серьёзность: высокая
- Директивы: `add_header`, `more_set_headers`

## Плохой пример

```nginx
location /api/ {
    add_header Access-Control-Allow-Origin $http_origin always;
    add_header Access-Control-Allow-Credentials true always;
}
```

Браузеры не принимают `Access-Control-Allow-Origin: *` вместе с учётными данными. Возврат `$http_origin` обходит этот запрет, но доверяет всем сайтам сразу.

Проверка отслеживает значение и через `set` и `map`. Если в `map` значение `default` равно `$http_origin`, доступ тоже открыт всем.

--8<-- "ru/snippets/amplify-cta.md"

## Хороший пример

Перечислите доверенные источники и оставьте значение по умолчанию пустым. NGINX не отправляет заголовок с пустым значением.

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

`Vary: Origin` не даёт общему кешу отдать ответ для одного сайта другому.

Если ответ одинаков для всех и cookie не нужны, используйте `Access-Control-Allow-Origin *` и уберите `Access-Control-Allow-Credentials`.

## Что не сообщается

- Источник, который сначала проверен через `if ($http_origin ~ ...)` или список в `map`. Такие шаблоны разбирает проверка [`origins`](origins.md).
- Возврат источника без `Access-Control-Allow-Credentials: true`.
- Заголовки, которые выставляет приложение за NGINX: Gixy их не видит.
