# Модель угроз (STRIDE)

**Объект:** appsec-pet (Express API + статический frontend)
**Методология:** STRIDE
**Дата:** 2026-12-24

## Границы доверия

- Браузер пользователя ↔ Express API (HTTPS в prod, HTTP в demo)
- Express API ↔ in-memory store (в demo — без БД)
- В prod: API ↔ PostgreSQL, API ↔ внешние сервисы (OAuth, платежи)

## Активы

- Учётные данные пользователей (пароли, JWT)
- Заметки пользователей
- Роли и права доступа
- Секреты приложения (JWT_SECRET)

## STRIDE-анализ

| Категория | Угроза | Пример в appsec-pet | Митигация |
|---|---|---|---|
| **S**poofing | Подделка JWT | Слабый секрет, alg=none | Сильный секрет из env, фиксированный alg, короткий срок |
| **T**ampering | Изменение чужой заметки | Нет проверки владельца в `/api/notes` | Авторизация на уровне ресурса |
| **R**epudiation | Нет аудита действий | Нет логов | Структурированные логи с user_id и action |
| **I**nformation disclosure | IDOR в `/api/users/:id` | Отдаёт password/email | Не отдавать чувствительные поля, RBAC |
| **D**enial of service | Нет rate limit | `/api/login` без ограничений | Rate limiting, captcha, блокировка после N попыток |
| **E**levation of privilege | Нет проверки роли | `/api/users` доступен всем | RBAC, проверка роли на каждом endpoint |

## Приоритеты

1. **High:** IDOR, Weak JWT, XSS (reflected + stored), инъекция через eval
2. **Medium:** Open Redirect, отсутствие security-заголовков
3. **Low:** отсутствие rate limiting, аудита