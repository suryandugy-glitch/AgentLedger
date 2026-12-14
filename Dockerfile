FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/agentledger
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agentledger ./agentledger

RUN useradd --system --uid 10001 agentledger \
    && mkdir -p /srv/agentledger/workspace /srv/agentledger/data/snapshots \
    && chown -R agentledger:agentledger /srv/agentledger
USER agentledger

EXPOSE 8000
CMD ["uvicorn", "agentledger.main:app", "--host", "0.0.0.0", "--port", "8000"]
