FROM python:3.12-slim

# Backend Python deps come from requirements.txt; semgrep is a CLI installed
# separately with pipx; gitleaks and trivy are Go binaries with no PyPI
# package, and git is needed for /scan/url clones.
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates pipx \
    && rm -rf /var/lib/apt/lists/*

RUN curl -sSfL https://raw.githubusercontent.com/gitleaks/gitleaks/master/scripts/install.sh | sh -s -- -b /usr/local/bin
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# semgrep is only ever invoked as a command, and it hard-pins an older mcp
# (mcp==1.29.0), which conflicts with the backend's mcp>=1.30.0,<2 (the 1.x
# line with the known mcp CVEs fixed). pipx gives semgrep its own venv so the
# two dependency trees resolve independently.
ENV PIPX_BIN_DIR=/usr/local/bin
RUN pipx install "semgrep>=1.90.0"

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV API_HOST=0.0.0.0
EXPOSE 8001

CMD ["python", "main.py"]
