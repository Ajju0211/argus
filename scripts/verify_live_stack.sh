#!/usr/bin/env bash
# ==============================================================================
# ARGUS — Pre-Demo Live Stack Health Verification Script (LE-06)
#
# Verifies end-to-end readiness of the live security assessment stack:
# 1. Self-hosted Bifrost AI Gateway (/models endpoint)
# 2. OWASP ZAP Daemon Sidecar (/JSON/core/view/version/)
# 3. Nuclei binary and pinned template directory
# 4. Nmap network scanning binary
# 5. Mock Target Lab service
# ==============================================================================

set -euo pipefail

BIFROST_URL="${ARGUS_BIFROST_BASE_URL:-http://localhost:8080/v1}"
ZAP_URL="${ARGUS_ZAP_API_URL:-http://localhost:8081}"
LAB_URL="${ARGUS_LAB_URL:-http://localhost:8888}"
ZAP_API_KEY="${ARGUS_ZAP_API_KEY:-argus-zap-secret-key}"
TEMPLATES_DIR="${ARGUS_NUCLEI_TEMPLATES_DIR:-/templates/pinned}"

echo "============================================================"
echo " ARGUS — Verifying Live Execution Stack"
echo "============================================================"

FAILED=0

# 1. Check Bifrost Gateway
echo -n "[*] Checking Bifrost Gateway (${BIFROST_URL})... "
if curl -s -f -m 3 "${BIFROST_URL}/models" >/dev/null 2>&1 || curl -s -f -m 3 "${BIFROST_URL%/v1}/healthz" >/dev/null 2>&1; then
    echo "OK"
else
    echo "FAILED"
    echo "    Error: Bifrost AI Gateway is not reachable at ${BIFROST_URL}."
    echo "    Resolution: Ensure the bifrost service is running (docker compose up -d bifrost)."
    FAILED=1
fi

# 2. Check ZAP Sidecar Daemon
echo -n "[*] Checking OWASP ZAP Daemon (${ZAP_URL})... "
if curl -s -f -m 3 "${ZAP_URL}/JSON/core/view/version/?apikey=${ZAP_API_KEY}" >/dev/null 2>&1; then
    echo "OK"
else
    echo "WARNING / DEGRADED"
    echo "    Note: ZAP sidecar not reachable at ${ZAP_URL}. Web crawl/passive scan will be excluded."
fi

# 3. Check Nuclei Binary & Templates
echo -n "[*] Checking Nuclei Vulnerability Scanner... "
if command -v nuclei >/dev/null 2>&1; then
    NUCLEI_VER=$(nuclei -version 2>&1 | head -n 1 || echo "installed")
    echo "OK (${NUCLEI_VER})"
else
    echo "FAILED"
    echo "    Error: 'nuclei' binary not found on PATH."
    echo "    Resolution: Install Nuclei or run ARGUS within its Docker container."
    FAILED=1
fi

echo -n "[*] Checking Nuclei Pinned Templates (${TEMPLATES_DIR})... "
if [ -d "${TEMPLATES_DIR}" ] && compgen -G "${TEMPLATES_DIR}/*.yaml" > /dev/null; then
    COUNT=$(compgen -G "${TEMPLATES_DIR}/*.yaml" | wc -l | tr -d ' ')
    echo "OK (${COUNT} templates found)"
elif [ -d "infrastructure/docker/lab/templates" ]; then
    COUNT=$(compgen -G "infrastructure/docker/lab/templates/*.yaml" | wc -l | tr -d ' ')
    echo "OK (${COUNT} local fallback templates found)"
else
    echo "FAILED"
    echo "    Error: Pinned templates directory '${TEMPLATES_DIR}' does not exist or has no .yaml files."
    FAILED=1
fi

# 4. Check Nmap Binary
echo -n "[*] Checking Nmap Scanner... "
if command -v nmap >/dev/null 2>&1; then
    NMAP_VER=$(nmap --version 2>&1 | head -n 1 || echo "installed")
    echo "OK (${NMAP_VER})"
else
    echo "FAILED"
    echo "    Error: 'nmap' binary not found on PATH."
    echo "    Resolution: Install Nmap (brew install nmap / apt install nmap)."
    FAILED=1
fi

# 5. Check Mock Target Lab
echo -n "[*] Checking Mock Target Lab (${LAB_URL})... "
if curl -s -f -m 3 "${LAB_URL}/" >/dev/null 2>&1; then
    echo "OK"
else
    echo "FAILED"
    echo "    Error: Mock Target Lab is not responding at ${LAB_URL}."
    echo "    Resolution: Ensure mock-target-lab container is running (docker compose up -d mock-target-lab)."
    FAILED=1
fi

echo "============================================================"
if [ "${FAILED}" -eq 0 ]; then
    echo " [✓] ALL MANDATORY LIVE STACK COMPONENTS READY."
    echo "============================================================"
    exit 0
else
    echo " [✗] ONE OR MORE MANDATORY STACK COMPONENTS FAILED."
    echo "============================================================"
    exit 1
fi

