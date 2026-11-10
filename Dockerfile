FROM python:3.11-slim

WORKDIR /app

# Устанавливаем зависимости системы
RUN apt-get update && apt-get install -y libgl1 libglib2.0-0 && rm -rf /var/lib/apt/lists/*

COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt && pip install pyyaml scikit-learn fastapi uvicorn python-multipart imagehash

COPY . .

# Открываем порт для API
EXPOSE 8000

# По умолчанию запускаем API
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]