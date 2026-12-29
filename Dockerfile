FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir starlette uvicorn cryptography openpyxl defusedxml pdfplumber
COPY app.py index.html archive.html admin.html ui.css /app/
CMD ["sh","-c","umask 077; exec uvicorn app:api --host 0.0.0.0 --port ${PORT:-8080} --no-access-log --no-proxy-headers"]
