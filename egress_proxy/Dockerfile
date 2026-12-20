FROM python:3.12-slim
WORKDIR /app
COPY common /app/common
COPY egress_proxy/proxy.py /app/proxy.py
USER 65534:65534
EXPOSE 8003
CMD ["python3", "/app/proxy.py"]
