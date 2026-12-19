FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG LAB_UID=10001
COPY gabriel/identity/requirements-browser.txt /tmp/requirements-browser.txt
RUN apt-get update && apt-get install -y --no-install-recommends chromium libnss3-tools ca-certificates \
    && pip install --no-cache-dir -r /tmp/requirements-browser.txt \
    && useradd --uid "$LAB_UID" --create-home browserlab
WORKDIR /lab
COPY testing/gabriel_console/browser.py /lab/browser.py
COPY gabriel/identity/console_compatibility.py gabriel/identity/wazuh_reader.py /lab/gabriel/identity/
USER browserlab
ENTRYPOINT ["python", "/lab/browser.py"]
