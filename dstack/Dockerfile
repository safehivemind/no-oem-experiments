FROM python:3.12-slim@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea
WORKDIR /app
COPY dstack/requirements.lock ./requirements.lock
RUN pip install --no-cache-dir -r requirements.lock
COPY common/protocol.py common/peer.py common/parcel_receipt.py ./common/
COPY dstack/agent.py dstack/participant.py dstack/policy.py dstack/live.py ./dstack/
COPY dstack/adapter-runtime.json dstack/live-policy.json ./dstack/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["python", "-m", "dstack.agent"]
