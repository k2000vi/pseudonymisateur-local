# --- Stage 1 : Construction de l'environnement virtuel et pré-chargement ONNX Latin ---
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

# Installe les dépendances OCR (opencv-python-headless) et pré-embarque les modèles ONNX
# PP-OCRv5 Latin (français) directement dans /opt/venv pour un runtime 100 % hors-ligne.
RUN pip install --upgrade pip && \
    pip install ".[ocr]" && \
    python -c "from pseudonymisateur.ocr_compilateur import precharger_moteur_ocr; precharger_moteur_ocr()"

# --- Stage 2 : Image finale minimale non-root (100 % hors-ligne au runtime, zéro X11/OpenGL) ---
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    PSEUDO_HOST=0.0.0.0 \
    PSEUDO_PORT=8000 \
    TMPDIR=/tmp

# Dépendance native minimale OpenMP pour onnxruntime CPU (opencv-python-headless ne requiert pas libgl1)
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 appuser && \
    useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home appuser

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv

USER appuser

# Vérifie en tant qu'utilisateur non-root que les modèles ONNX embarqués chargent sans écriture.
RUN python -c "from pseudonymisateur.ocr_compilateur import precharger_moteur_ocr; precharger_moteur_ocr()"

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.environ.get('PSEUDO_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/sante', timeout=3)"

CMD ["python", "-m", "pseudonymisateur"]
