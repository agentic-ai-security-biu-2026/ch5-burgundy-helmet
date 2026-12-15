FROM python:3.12-slim
WORKDIR /app
COPY common /app/common
COPY db /app/db
COPY tool_server/server.py /app/server.py
RUN python3 /app/db/init_db.py
EXPOSE 8001
CMD ["python3", "/app/server.py"]
