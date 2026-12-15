FROM python:3.12-slim
WORKDIR /app
COPY common /app/common
COPY agent_app/app.py /app/app.py
EXPOSE 8000
CMD ["python3", "/app/app.py"]
