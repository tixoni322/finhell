# ФинХелл — оптимизатор капитала

Финансовый планировщик для России: считает, как капитал, ежемесячные взносы и
горизонт превращаются в результат при разных уровнях риска. Внутри — три
продукта:

| Версия | Что это | Где |
|---|---|---|
| calc | Бесплатные калькуляторы: ипотека, кредит, вклад, ОФЗ, облигации, недвижимость, инфляция | `/calculators` |
| v1 | Пошаговый экономический симулятор: резерв, долги, облигации, акции, недвижимость, Монте-Карло | `/` |
| v2 | Оптимизатор капитала: три уровня риска, 10 000+ путей, стресс-тесты, сравнения, AI | `/optimizer` |

Все три работают в одном FastAPI-приложении. Акции и криптовалюта в v2 исключены:
только вклады, накопительные счета, ОФЗ, корпоративные и муниципальные
облигации, арендная недвижимость и ипотека.

## Быстрый старт

Из корня проекта:

```powershell
# доступ только с этого компьютера
.\myvenv\Scripts\python.exe -m uvicorn DefultCredit.simulator:app --host 127.0.0.1 --port 8002 --no-server-header

# доступ с телефона в той же Wi-Fi сети
.\myvenv\Scripts\python.exe -m uvicorn DefultCredit.simulator:app --host 0.0.0.0 --port 8002 --no-server-header
```

Открыть:

- <http://127.0.0.1:8002/calculators> — бесплатные калькуляторы;
- <http://127.0.0.1:8002/optimizer> — оптимизатор v2;
- <http://127.0.0.1:8002/> — симулятор v1;
- <http://127.0.0.1:8002/docs> — Swagger / OpenAPI;
- <http://127.0.0.1:8002/api/v2/health> — проверка v2.

Калькуляторы открываются без регистрации и не списывают токены.
При первом открытии `/optimizer` зарегистрируйтесь по email — без входа
расчёты и AI-чат недоступны. Пользователи хранятся в SQLite
(`DefultCredit/data/finhell.db`), секрет подписи токенов — в
`DefultCredit/data/auth_secret`. Для production задайте `FINHELL_AUTH_SECRET`,
`FINHELL_DB_PATH` и `FINHELL_TOKEN_TTL_SECONDS`.

Параметры токен-экономики переопределяются через окружение:
`FINHELL_CALCULATION_COST_TOKENS` (по умолчанию 1),
`FINHELL_AD_REWARD_TOKENS` (5), `FINHELL_AD_DURATION_SECONDS` (15),
`FINHELL_AD_COOLDOWN_SECONDS` (30) и `FINHELL_AD_DAILY_LIMIT` (20).

Монетизация настраивается отдельно:

- `FINHELL_PAYMENT_PROVIDER` — `auto` (по умолчанию), `yookassa` или `demo`.
  При `auto` ЮKassa включается, если заданы оба ключа, иначе работает демо.
- `FINHELL_PUBLIC_URL` — публичный адрес сайта для платёжных ссылок.
- `FINHELL_YOOKASSA_SHOP_ID`, `FINHELL_YOOKASSA_SECRET_KEY` — ключи ЮKassa.
- `FINHELL_ADS_ENABLED` — `1`/`0`, показывать рекламные слоты.
- `FINHELL_PARTNER_OFFERS_JSON` — JSON-массив партнёрских предложений.

Без ключей ЮKassa сайт и приложение работают в демо-режиме: заказ создаётся,
но деньги не списываются. На сайте открывается брендированная страница
`/billing/demo/{order_id}`, в приложении покупку завершает кнопка
«Завершить демо». Реальные платежи включаются только после настройки ключей.

## Безопасность

Бэкенд по умолчанию включает базовую защиту; для LAN-запуска ничего
дополнительно настраивать не нужно.

- **Секрет токенов:** `FINHELL_AUTH_SECRET` должен быть не короче 32 байт,
  иначе приложение не стартует. Без переменной окружения создаётся
  `DefultCredit/data/auth_secret` (48 случайных байт, права `0600` на POSIX).
  Для production сгенерируйте секрет:
  `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- **Пароли:** PBKDF2-HMAC-SHA256 с индивидуальной солью; при проверке
  отклоняются подозрительно большие значения итераций из БД.
- **Отзыв токенов:** `POST /api/v2/auth/logout` увеличивает версию токенов
  пользователя, поэтому старые токены всех устройств сразу получают 401.
- **Лимиты запросов (in-memory, sliding window):** вход — 30 попыток/15 мин
  с IP и 8 ошибок/15 мин на email+IP, регистрация — 10/час с IP, расчёты —
  30/мин на пользователя, async-расчёты — 10/мин, AI — 30/мин, checkout —
  10/мин, демо-оплата и вебхук — по IP, обновление макроданных —
  6/мин с IP. Ответ 429 содержит `Retry-After` и `code: "rate_limited"`.
  Переопределение: `FINHELL_RATE_LIMIT_REGISTER_PER_HOUR`,
  `FINHELL_RATE_LIMIT_LOGIN_PER_15MIN`, `FINHELL_RATE_LIMIT_LOGIN_FAILURES`,
  `FINHELL_RATE_LIMIT_OPTIMIZE_PER_MIN`, `FINHELL_RATE_LIMIT_ASYNC_PER_MIN`,
  `FINHELL_RATE_LIMIT_AI_PER_MIN`, `FINHELL_RATE_LIMIT_CHECKOUT_PER_MIN`,
  `FINHELL_RATE_LIMIT_REFRESH_PER_MIN`. Для тестов лимиты отключаются
  `FINHELL_RATE_LIMIT_ENABLED=0` (в production не используйте).
- **Лимиты ресурсов:** тела запросов больше `FINHELL_MAX_BODY_BYTES`
  (1 МиБ) получают 413; одновременно активных фоновых расчётов не больше
  `OPTIMIZER_MAX_ACTIVE_JOBS_PER_USER` (3) на пользователя и
  `OPTIMIZER_MAX_ACTIVE_JOBS` (64) всего; незавершённых заказов —
  `FINHELL_MAX_PENDING_ORDERS` (20) на пользователя.
- **Заголовки:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-*`,
  CSP для HTML-страниц (для `/docs` отдельная политика с CDN Swagger/ReDoc),
  `Cache-Control: no-store` для `/api/*`, заголовок `Server` скрывается
  приложением и флагом uvicorn `--no-server-header` (в `start_lan.ps1` указан).
  За `FINHELL_HSTS=1` включается HSTS — используйте только за HTTPS.
- **Хост и документация:** `FINHELL_ALLOWED_HOSTS=example.com,192.168.1.10`
  включает проверку `Host`; `FINHELL_DOCS_ENABLED=0` отключает `/docs`,
  `/redoc` и `/openapi.json` в production.
- **Прокси и IP:** `X-Forwarded-For` принимается только от loopback-прокси
  (`lan_server.py` его выставляет). При необходимости доверие отключается
  `FINHELL_TRUST_PROXY=0`. Лимиты хранятся в памяти процесса, поэтому при
  нескольких workers/инстансах нужен внешний rate limiter (Redis и т.п.).
- **Платежи:** вебхук ЮKassa перепроверяет и успех, и отмену платежа через
  API ЮKassa (id, статус, метаданные `order_id`); сумма и валюта
  перепроверяются при начислении. Повторное начисление идемпотентно.

## Что умеет v2

- **Вход:** капитал, взнос, горизонт 1–600 месяцев, риск-профиль, ликвидность,
  кредит, ипотека, ИИС, вклады, цель, расходы, регион.
- **Макроданные:** ключевая ставка, инфляция, FX, кривая ОФЗ, ставки вкладов и
  ипотеки. У каждой цифры — источник, время и пометка fallback.
- **Инструменты:** вклады, накопительный счёт, короткие и длинные ОФЗ,
  корпоративные и муниципальные облигации, арендная недвижимость, ипотечные
  сценарии с плечом.
- **Расчёт:** 10–18 сценариев, 10 000 путей Монте-Карло на сценарий,
  нормальное / t-распределение / историческая выборка.
- **Метрики:** номинальная и реальная доходность, YTM, дюрация, волатильность,
  VaR95, CVaR95, максимальная просадка, Sharpe, Sortino, вероятность цели и
  убытка, P5/P25/P50/P75/P95, гистограмма, налоги, вычеты, комиссии, NPV/IRR.
- **Стресс-тесты:** ставка ±100/300/500 б.п., инфляция +3 п.п., налоги +2 п.п.,
  недвижимость −20%, ипотечная ставка +3 п.п.
- **Сравнения:** аренда vs покупка, досрочное погашение vs инвестирование.
- **AI:** объяснение и чат по детерминированному JSON-контексту; валидатор
  блокирует выдуманные числа; провайдеры OpenAI/Anthropic/YandexGPT/GigaChat
  опциональны, без ключей работает шаблонный режим.
- **Авторизация:** регистрация и вход по email и паролю. Пароли хранятся в
  SQLite только как PBKDF2-HMAC-SHA256 хеши (600 000 итераций, индивидуальная
  соль), токен — HMAC-SHA256 подпись со сроком 30 дней. Расчёты, задания и
  AI-методы доступны только после входа.
- **Токены и монетизация:** каждый расчёт стоит 1 токен. Токены можно
  получить за rewarded-рекламу (5 токенов за 15-секундный ролик, кулдаун
  30 секунд, лимит 20 просмотров в день) или купить пакетом: 50 / 150 / 500
  токенов за 149 / 349 / 990 ₽. Подписка Premium (399 ₽/мес или 2 990 ₽/год)
  делает расчёты бесплатными и отключает рекламу с партнёрскими блоками.
  Баланс, заказы и сессии рекламы хранятся в SQLite; начисление проверяет
  сервер. При нулевом балансе API отвечает 402, а интерфейс открывает окно
  рекламы или тарифы.
- **Калькуляторы:** бесплатный раздел `/calculators` и вкладки в мобильном
  приложении: ипотека, кредит, вклад, ОФЗ, облигации, недвижимость, инфляция.
  Считают доход, налоги и влияние инфляции отдельными блоками; токены за них не
  списываются.
- **UI:** Sber-style, зелёный/белый/почти чёрный, светлая и тёмная темы,
  адаптивная вёрстка, графики и модалки. На сайте и в приложении кнопка меню
  слева сверху открывает панель на половину экрана с быстрым выбором
  калькулятора; в приложении также есть нижняя навигация
  «Оптимизатор / Калькуляторы».

## Структура

```text
DefultCredit/
├── simulator.py              FastAPI-приложение: v1, v2 и калькуляторы
├── simulator_engine.py       движок v1
├── simulator_plan.py         план v1
├── templates/
│   ├── simulator.html        интерфейс v1
│   ├── calculators.html      бесплатные калькуляторы
│   ├── optimizer.html        интерфейс v2
│   └── billing_demo.html     страница демо-оплаты
├── static/
│   ├── app.js                фронтенд v1
│   ├── calculators.css       дизайн калькуляторов
│   ├── calculators.js        семь калькуляторов, меню, темы
│   ├── optimizer.css         дизайн-система v2
│   ├── optimizer.js          фронтенд v2
│   ├── billing.css           тарифы, Premium и рекламные блоки
│   └── billing.js            каталог, оплата, polling, офферы
├── optimizer/
│   ├── models.py             Pydantic-модели
│   ├── auth.py               email-авторизация, PBKDF2, HMAC, токен-экономика
│   ├── billing.py            тарифы, заказы, ЮKassa, демо-оплата, офферы
│   ├── billing_api.py        маршруты /api/v2/billing и /monetization
│   ├── market_data.py        ЦБ РФ, MOEX ISS, кэш, fallback
│   ├── instruments.py        активы, сценарии, портфельные метрики
│   ├── taxes.py              НДФЛ, ИИС, аннуитет, NPV/IRR
│   ├── engine.py             Монте-Карло, стресс-тесты, ранжирование
│   ├── ai.py                 контекст, валидатор, провайдеры, SSE
│   ├── jobs.py               фоновые задания с привязкой к пользователю
│   └── api.py                маршруты /api/v2
└── tests/
    ├── test_simulator_engine.py
    ├── test_optimizer.py
    ├── test_auth.py          регистрация, вход, защита API и заданий
    └── test_billing.py       каталог, заказы, демо-оплата, Premium, вебхук

docs/CAPITAL_OPTIMIZER.md     полная документация v2
mobile/                       Flutter-клиент Android (APK в Releases)
```

## Android APK

Готовый release APK:
[Finhell-v0.8.0.apk](https://github.com/user569name/finhell/releases/download/v0.8.0/Finhell-v0.8.0.apk)
(~56 МБ, package `ru.finhell.finhell`, minSdk 24, targetSdk 36). Собирается
в GitHub Actions workflow `.github/workflows/android-apk.yml`. При первом
запуске можно пользоваться интерфейсом и калькуляторами без регистрации;
вход по email нужен для прогноза капитала, токенов и Premium.

В шапке приложения виден баланс токенов. Нажмите на него, чтобы открыть
«Premium и токены»: пакеты токенов и подписку. Бесплатный пользователь может
посмотреть rewarded-рекламу или купить пакет; Premium отключает списания,
рекламу и партнёрские блоки. Реальная оплата открывается в браузере, после
возврата приложение проверяет заказ. В демо-режиме покупка завершается
кнопкой «Завершить демо». Баннерный слот и rewarded-окно размечены как точки
интеграции AdMob / Yandex Mobile Ads.

Нижняя навигация состоит из трёх вкладок. «План» — форма цели и запуск
оптимизации. «Калькуляторы» — бесплатные расчёты: вклад, ОФЗ, облигации,
недвижимость, ипотека, кредит и инфляция. «Профиль» — вход или регистрация,
баланс и Premium после входа, светлая или тёмная тема, адрес сервера и
«О приложении». Те же калькуляторы доступны на сайте в разделе `/calculators`.

```powershell
adb install -r Finhell-v0.8.0.apk
```

Адрес API меняется в «Профиле» → «Адрес сервера»: для эмулятора —
`http://10.0.2.2:8002`, для телефона — `http://<IP-компьютера>:8002`.

## API v2

Сначала зарегистрируйтесь или войдите — в ответ придёт Bearer-токен:

```bash
curl -X POST http://127.0.0.1:8002/api/v2/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com", "password": "password123", "name": "Имя"}'

curl -X POST http://127.0.0.1:8002/api/v2/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "you@example.com", "password": "password123"}'
```

Дальше передавайте токен в заголовке `Authorization: Bearer <token>`.
Публично доступны `/api/v2/health`, `/macro`, `/instruments`, `/scenarios` и
`/compare/*`; расчёты, задания и AI требуют входа.

### Токены и rewarded-реклама

```bash
# баланс, стоимость расчёта и условия рекламы
curl http://127.0.0.1:8002/api/v2/tokens \
  -H "Authorization: Bearer <token>"

# старт показа: создаёт сессию на 15 секунд
curl -X POST http://127.0.0.1:8002/api/v2/tokens/ad/start \
  -H "Authorization: Bearer <token>"

# начисление после полного просмотра
curl -X POST http://127.0.0.1:8002/api/v2/tokens/ad/complete \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"session_id": "ad_..."}'
```

Награда начисляется только если с момента старта прошло не меньше
`FINHELL_AD_DURATION_SECONDS`. Повторный запрос награды за ту же сессию
отклоняется, кулдаун и дневной лимит проверяются на сервере. Если токенов
не хватает, `/optimize` и `/optimize/async` возвращают **402** с кодом
`insufficient_tokens`; при ошибке фонового задания списание возвращается.

Premium делает `effective_calculation_cost` равным 0: расчёт проходит без
списания, а сайт и приложение скрывают рекламу и партнёрские блоки.

### Тарифы, заказы и Premium

```bash
# каталог: 3 пакета токенов и 2 плана Premium
curl http://127.0.0.1:8002/api/v2/billing/catalog

# баланс, Premium и последние заказы
curl http://127.0.0.1:8002/api/v2/billing/status \
  -H "Authorization: Bearer <token>"

# создать заказ; вернётся confirmation_url и (в демо) demo_token
curl -X POST http://127.0.0.1:8002/api/v2/billing/checkout \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"product_id": "premium_1m", "return_path": "/optimizer"}'

# проверить статус заказа после возврата из браузера
curl http://127.0.0.1:8002/api/v2/billing/orders/<order_id> \
  -H "Authorization: Bearer <token>"
```

В демо-режиме оплату завершает `POST /api/v2/billing/demo/{order_id}/complete`
с `{"token": "<demo_token>"}`. В ЮKassa заказ подтверждается вебхуком
`POST /api/v2/billing/webhook/yookassa`; сервер перепроверяет платёж через API
ЮKassa, сумму, валюту и `order_id`, после чего идемпотентно начисляет токены
или Premium. Публичный `GET /api/v2/monetization` отдаёт настройки рекламных
слотов и партнёрские предложения.

```bash
# макросрез (публично)
curl http://127.0.0.1:8002/api/v2/macro

# синхронный расчёт (до 3000 путей)
curl -X POST http://127.0.0.1:8002/api/v2/optimize \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{
    "profile": {
      "capital": 500000,
      "monthly": 20000,
      "horizon_months": 60,
      "goal_amount": 1500000
    },
    "options": {"monte_carlo_paths": 1000, "max_scenarios": 10}
  }'

# асинхронный расчёт (10 000 путей)
curl -X POST http://127.0.0.1:8002/api/v2/optimize/async \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"profile": {"capital": 500000, "monthly": 20000, "horizon_months": 60},
       "options": {"monte_carlo_paths": 10000, "max_scenarios": 10}}'

# статус задания (только своё задание)
curl http://127.0.0.1:8002/api/v2/jobs/<job_id> \
  -H "Authorization: Bearer <token>"
```

## Тесты

```powershell
.\myvenv\Scripts\python.exe -m unittest discover -s DefultCredit/tests -v
```

86 тестов: налоги, аннуитеты, NPV/IRR, каталог инструментов, сценарии,
ликвидность, ипотека, Монте-Карло, стресс-тесты, ранжирование, AI-валидатор,
чат, парсер MOEX, v1-симулятор, регистрация/вход, защита API, токен-экономика
(списание, возврат, кулдаун, лимит и начисление за рекламу), каталог тарифов,
демо-оплата, Premium и проверка вебхука ЮKassa.

## Ограничения

- Расчётное ядро — чистый Python: 10 000 путей × 10 сценариев занимают ~20 с.
  Для production нужен NumPy/SciPy или векторизация.
- Живые данные ЦБ/MOEX запрашиваются только при `refresh=true`; по умолчанию
  используется кэш или демо-срез.
- LLM-провайдеры реализованы, но без ключей проверен только шаблонный режим.
- APK собран в GitHub Actions; локально Flutter/Dart SDK не установлен.
- Это не индивидуальная инвестиционная рекомендация. Проверяйте условия
  у банка, брокера и налогового консультанта.

## Документация

- `docs/CAPITAL_OPTIMIZER.md` — архитектура, алгоритмы, AI-слой, риск-модуль,
  API, производительность, roadmap.
- `DefultCredit/README_SIMULATOR.md` — v1-симулятор.
- `mobile/README.md` — запуск Flutter-клиента.
