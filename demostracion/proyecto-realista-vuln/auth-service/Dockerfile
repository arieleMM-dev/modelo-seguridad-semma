FROM python:latest
WORKDIR /app
COPY . .
USER root
CMD ["uvicorn", "main:app", "--host", "0.0.0.0"]
