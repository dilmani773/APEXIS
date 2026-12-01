# ── APEXIS · Hugging Face Spaces Dockerfile ──────────────────────────────────
# Single container: FastAPI backend + React static files on port 7860
# HF Spaces requires port 7860

FROM python:3.11-slim

# System deps
RUN apt-get update && apt-get install -y \
    gcc g++ git curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Python dependencies ───────────────────────────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Copy project files ────────────────────────────────────────────────────────
COPY forge/        ./forge/
COPY brain/        ./brain/
COPY backend/      ./backend/
COPY oracle/       ./oracle/
COPY dashboard/build/ ./dashboard/build/

# Create data directory
RUN mkdir -p data/raw data/processed data/samples

# ── Pre-load demo alerts into SQLite at build time ────────────────────────────
COPY scripts/ ./scripts/
RUN python scripts/preload_demo.py

# ── HF Spaces runs as non-root user ──────────────────────────────────────────
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

# ── Start FastAPI on port 7860 ────────────────────────────────────────────────
EXPOSE 7860
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "7860"]