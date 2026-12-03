# Imagem única das ferramentas Python do laboratório (labtk, sensores e serviços de banner).
FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/lab/src \
    LAB_ROOT=/lab \
    HOME=/tmp

# tshark é o motor de decodificação usado pelo PyShark
RUN apt-get update \
 && apt-get install -y --no-install-recommends tshark \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY data ./data
RUN mkdir -p /lab/output && chmod 777 /lab/output

ENTRYPOINT ["python", "-m", "labtk"]
