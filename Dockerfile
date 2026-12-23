FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DATA_DIR=/app/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin mcp \
 && mkdir -p /app/data && chown 10001:10001 /app/data

COPY server.py login_status.py oauth.py mail_compose.py mail_read.py mail_modify.py ./
# Synology ACLs on the build context can arrive as "execute only" for others,
# which leaves the code unreadable for the unprivileged runtime user.
RUN chmod 0644 /app/*.py

USER 10001:10001
EXPOSE 8765

CMD ["python", "server.py"]
