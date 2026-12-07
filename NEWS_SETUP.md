# Telegram → «Новости игровые»

## Что изменено
- `worker.js`: отдельный `POST /api/bot/news` с проверкой `BOT_SECRET`, дедупликацией по `source_id`, хранением всех записей в `news:all` и отдачей изображений через `GET /api/news/media/<key>`.
- `updates.html`: карточки новостей показывают фотографии и сохраняют переносы строк.
- `bot/bot.py`: обработчик `channel_post` для `@arizona_faraway26`.
- `bot/import_telegram_export.py`: импорт Telegram Desktop `result.json` и папки `photos`.

## Обязательная настройка Cloudflare
1. В Cloudflare R2 создать bucket, например `faraway-news-media`.
2. В настройках Worker добавить R2 bucket binding с именем **`NEWS_MEDIA`**, привязанный к этому bucket.
3. Проверить, что у Worker уже заданы секреты `BOT_SECRET` и `JWT_SECRET`, а также KV binding `AZFW_KV`.
4. Значение `BOT_SECRET` должно совпадать с переменной `BOT_SECRET` в `.env` на VPS. Не использовать старый секрет из исходного архива — его следует заменить.
5. После настройки задеплоить обновлённый `worker.js`.

## Настройка бота на Windows VPS
1. В каталоге `bot` скопировать `.env.example` в `.env`.
2. Заполнить `BOT_TOKEN` новым токеном Telegram, `BOT_SECRET` новым секретом Worker. `WORKER_URL` и `CHANNEL_USERNAME` уже имеют нужные значения.
3. Установить зависимости, если их ещё нет: `pip install aiogram aiohttp python-dotenv`.
4. Перезапустить бота. При появлении нового поста в канале в логах должна появиться строка `[NEWS] ... saved`.

## Импорт архива
Распаковать `ChatExport_2026-12-07.zip` на VPS (или на машине, где запускается скрипт), чтобы рядом с `result.json` была папка `photos`. Затем из каталога `bot` выполнить:

```powershell
python import_telegram_export.py "C:\путь\к\ChatExport_2026-12-07" --limit 5
```

После проверки пяти новостей выполнить полный импорт без `--limit 5`. Повторный запуск безопасен: уже импортированные Telegram message ID будут пропущены как дубликаты.

## Важно
Импорт и автоматическая публикация не запускались из этой среды и не меняли живой сайт. Сначала нужно настроить R2 binding и заменить раскрытые в старом архиве токены/секреты, затем развернуть Worker и проверить тестовый импорт.
