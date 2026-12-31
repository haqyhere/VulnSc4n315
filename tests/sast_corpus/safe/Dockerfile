FROM python:3.12-slim-bookworm
WORKDIR /app
RUN useradd --system appuser
COPY app.py /app/app.py
USER appuser
CMD ["python3", "app.py"]
