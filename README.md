# appsec-pet

Учебный проект для демонстрации навыков AppSec:
- SAST / SCA / secrets / DAST в GitHub Actions
- Python-скрипт для нормализации отчётов сканеров
- Отчёт по OWASP WSTG для учебного приложения
- Модель угроз по STRIDE

## Структура

- `app/` — минимальное уязвимое приложение (Express + статический frontend)
- `.github/workflows/security.yml` — пайплайн безопасности
- `scripts/normalize_reports.py` — нормализация отчётов в CSV
- `reports/wstg-report.md` — отчёт по WSTG
- `threat-model.md` — модель угроз по STRIDE

## Запуск приложения

    cd app
    npm install
    npm start

Сервер поднимется на `http://localhost:3000`.

## Намеренные уязвимости

| # | Уязвимость | Endpoint |
|---|---|---|
| 1 | Reflected XSS | `GET /search?q=...` |
| 2 | Stored XSS | `POST /api/notes`, `GET /api/notes?userId=1` |
| 3 | IDOR | `GET /api/users/:id` |
| 4 | Weak JWT | `POST /api/login` |
| 5 | Инъекция через eval | `GET /api/users?username=...` |
| 6 | Open Redirect | `GET /redirect?url=...` |
| 7 | Отсутствие security-заголовков | все ответы |

## Пайплайн

При пуше в `main` запускаются:
- **SAST** — Semgrep
- **Secrets** — gitleaks
- **SCA** — OSV-Scanner
- **DAST** — OWASP ZAP baseline
- **Normalize** — сводный CSV из отчётов