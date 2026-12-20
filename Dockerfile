# Base image
FROM python:3.12-slim

# Prevent Python from writing pyc files to disc and buffering stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PORT=8080

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY main.py db.py index.html ./
COPY assets ./assets

# Expose port (Cloud Run sets $PORT at runtime)
EXPOSE 8080

# Launch uvicorn listening on $PORT
CMD exec uvicorn main:app --host 0.0.0.0 --port ${PORT}
