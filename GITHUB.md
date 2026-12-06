# Публикация на GitHub

GitHub заблокировал автоматизированный браузер антибот-защитой, поэтому репозиторий нужно создать вручную. Код уже закоммичен в локальный git.

## 1. Создайте пустой репозиторий

Откройте https://github.com/new в своём обычном браузере:

- Repository name: `dantatool-web`
- Public (для Render и ссылки) или Private
- **Не** добавляйте README, .gitignore и license — они уже есть.

## 2. Запушьте код

В папке `webapp` выполните (подставьте свой логин):

```powershell
git remote add origin https://github.com/ВАШ_ЛОГИН/dantatool-web.git
git push -u origin main
```

При первом push Git Credential Manager откроет окно входа GitHub — войдите там. Пароль в чат не отправляйте.

Если `origin` уже существует:

```powershell
git remote set-url origin https://github.com/ВАШ_ЛОГИН/dantatool-web.git
git push -u origin main
```

## 3. Запуск сайта (Render)

1. https://render.com → **New → Web Service**.
2. Подключите репозиторий `dantatool-web`.
3. Render увидит `render.yaml`; если нет — Build: `pip install -r requirements.txt`, Start: `python server.py`.
4. Получите HTTPS-адрес.

Бесплатный Render засыпает после простоя (первый запрос 30–60 с). Для «всегда работает» — платный инстанс или VPS с `Dockerfile`.

## 4. GitHub Pages

Pages не запускает Python. Полноценный сайт там работать не будет — только статическая витрина. Для рабочего сервиса используйте Render/VPS.
