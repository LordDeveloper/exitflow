FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir dnspython==2.8.0
COPY agent/__init__.py agent/smart_dns_policy.py agent/smart_dns_relay.py agent/smart_dns_service.py /app/agent/
ENTRYPOINT ["python", "-m", "agent.smart_dns_service"]
