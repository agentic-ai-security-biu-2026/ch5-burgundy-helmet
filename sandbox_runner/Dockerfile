FROM python:3.12-slim
WORKDIR /app
COPY sandbox_runner/runner.py /app/runner.py
USER 65534:65534
EXPOSE 8002
CMD ["python3", "/app/runner.py"]
