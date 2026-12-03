FROM docker:27-cli AS docker_tools
FROM python:3.13-slim
COPY --from=docker_tools /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker_tools /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY monitor.py compose_updates.py web_control.py web_server.py release_notes.py ./
COPY web ./web
ENV PYTHONUNBUFFERED=1 HESTIA_WEB_PORT=8092 HESTIA_WEB_HOST=0.0.0.0
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8092/healthz', timeout=2)"
ENTRYPOINT ["python","monitor.py","--config","/data/hestia.json","--state-dir","/data/state"]
