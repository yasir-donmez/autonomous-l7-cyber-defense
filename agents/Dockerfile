FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt

COPY . ./agents

ENV PYTHONPATH=/app

EXPOSE 8000

CMD ["uvicorn", "agents.main:app", "--host", "0.0.0.0", "--port", "8000"]
