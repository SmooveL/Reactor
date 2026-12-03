# Reactor — запуск в Docker Desktop
FROM python:3.12-slim

WORKDIR /app

# xvfb + xauth — приложение запускает Chromium не headless (headless=False),
#                поэтому в контейнере нужен виртуальный дисплей; xvfb-run
#                требует xauth, иначе падает с «xauth command not found».
# libatomic1  — Playwright-драйвер (bundled Node) не запускается на slim
#              без libatomic.so.1: playwright install --with-deps падает
#              уже на запуске драйвера, до установки зависимостей Chromium.
# fonts-*     — чтобы страницы вендоров рендерились без «крокодиловых» шрифтов.
RUN apt-get update \
    && apt-get install -y --no-install-recommends xvfb xauth libatomic1 fonts-liberation fontconfig \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium

COPY . .

# GUI-сервер reactor слушает 127.0.0.1:8420 (см. server.py).
EXPOSE 8420

# xvfb-run — виртуальный дисплей для Playwright Chromium.
CMD ["sh", "-c", "xvfb-run -a python server.py"]
