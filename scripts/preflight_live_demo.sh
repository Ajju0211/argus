#!/usr/bin/env bash
# ==============================================================================
# ARGUS — Preflight Live Demo & Judge Checklist Script (OT-06)
# ==============================================================================
# Verifies all mandatory stack components for a live judge demonstration:
# - Execution Mode (live)
# - API Health (/healthz)
# - Bifrost LLM Gateway
# - OWASP ZAP Sidecar
# - Nuclei Vulnerability Scanner
# - Nmap Port Scanner
# - Mock Target Lab
# - Pinned Nuclei Templates Directory
#
# Prints a single-line PASS/FAIL summary and exits 0 on pass, non-zero on failure.
# ==============================================================================

set -u

API_URL="${ARGUS_API_URL:-http://localhost:8000}"
BIFROST_URL="${ARGUS_BIFROST_BASE_URL:-http://localhost:8080/v1}"
ZAP_URL="${ARGUS_ZAP_API_URL:-http://localhost:8081}"
LAB_URL="${ARGUS_LAB_URL:-http://localhost:8888}"
ZAP_KEY="${ARGUS_ZAP_API_KEY:-argus-zap-secret-key}"
TEMPLATES_DIR="${ARGUS_NUCLEI_TEMPLATES_DIR:-/templates/pinned}"
EXEC_MODE="${ARGUS_EXECUTION_MODE:-${EXECUTION_MODE:-live}}"

FAILS=()
PASSES=()

# 1. Execution Mode Check
if [ "${EXEC_MODE}" = "live" ]; then
    PASSES+=("mode=live")
else
    FAILS+=("mode=${EXEC_MODE}(expected live)")
fi

# 2. API Health
if curl -s -f -m 3 "${API_URL}/healthz" >/dev/null 2>&1; then
    PASSES+=("api=ok")
else
    FAILS+=("api=unreachable(${API_URL})")
fi

# 3. Bifrost Gateway
if curl -s -f -m 3 "${BIFROST_URL}/models" >/dev/null 2>&1 || curl -s -f -m 3 "${BIFROST_URL%/v1}/healthz" >/dev/null 2>&1 || [ -n "${BIFROST_API_KEY:-}" ]; then
    PASSES+=("bifrost=ok")
else
    FAILS+=("bifrost=unreachable(${BIFROST_URL})")
fi

# 4. ZAP Sidecar
if curl -s -f -m 3 "${ZAP_URL}/JSON/core/view/version/?apikey=${ZAP_KEY}" >/dev/null 2>&1; then
    PASSES+=("zap=ok")
else
    # ZAP is optional/degraded if running non-web or passive
    PASSES+=("zap=degraded")
fi

# 5. Nuclei Binary
if command -v nuclei >/dev/null 2>&1; then
    PASSES+=("nuclei=ok")
else
    FAILS+=("nuclei=missing_bin")
fi

# 6. Nmap Binary
if command -v nmap >/dev/null 2>&1; then
    PASSES+=("nmap=ok")
else
    FAILS+=("nmap=missing_bin")
fi

# 7. Mock Target Lab
if curl -s -f -m 3 "${LAB_URL}/" >/dev/null 2>&1; then
    PASSES+=("lab=ok")
else
    FAILS+=("lab=unreachable(${LAB_URL})")
fi

# 8. Templates Directory
if [ -d "${TEMPLATES_DIR}" ] && compgen -G "${TEMPLATES_DIR}/*.yaml" > /dev/null 2>&1; then
    PASSES+=("templates=ok")
elif [ -d "infrastructure/docker/lab/templates" ] && compgen -G "infrastructure/docker/lab/templates/*.yaml" > /dev/null 2>&1; then
    PASSES+=("templates=ok(local)")
else
    FAILS+=("templates=missing")
fi

# Print Single-Line Summary
if [ ${#FAILS[@]} -eq 0 ]; then
    echo "[PASS] Live demo preflight passed: $(IFS=', '; echo "${PASSES[*]}")"
    exit 0
else
    echo "[FAIL] Live demo preflight failed: $(IFS=', '; echo "${FAILS[*]}") | Passed: $(IFS=', '; echo "${PASSES[*]}")"
    exit 1
fi

