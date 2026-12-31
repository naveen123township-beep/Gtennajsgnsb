FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ESHU_WEB_HOST=0.0.0.0 \
    ESHU_RUNTIME_DIR=/tmp \
    PORT=8000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Restore the sealed vault from bin/vault_bundle.tar.gz when the upload did not
# include vault/ (Railway/GitHub uploads can drop binary folders).
RUN python3 bin/start_railway.py --prepare-only

EXPOSE 8000

CMD ["python", "bin/start_railway.py"]
