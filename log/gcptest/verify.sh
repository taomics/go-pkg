#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required}"
REGION="${REGION:-asia-northeast1}"
JOB_NAME="${JOB_NAME:-go-pkg-log-gcptest}"
OUT_JSON="${OUT_JSON:-}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

OUT_FILE="${OUT_JSON:-${TMP_DIR}/cloud_logging.json}"

EXECUTION_NAME="$(gcloud run jobs executions list \
  --job="${JOB_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --sort-by="~creationTimestamp" \
  --limit=1 \
  --format="value(name)" 2>/dev/null || true)"

if [[ -z "${EXECUTION_NAME}" ]]; then
  EXECUTION_NAME="$(gcloud run jobs executions list \
    --job="${JOB_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --sort-by="~creationTimestamp" \
    --limit=1 \
    --format="value(metadata.name)")"
fi

if [[ -z "${EXECUTION_NAME}" ]]; then
  echo "Error: failed to determine latest Cloud Run Job execution name." >&2
  exit 1
fi

echo "==> Latest execution: ${EXECUTION_NAME}"

FILTER="resource.type=\"cloud_run_job\" AND resource.labels.job_name=\"${JOB_NAME}\" AND resource.labels.location=\"${REGION}\" AND labels.\"run.googleapis.com/execution_name\"=\"${EXECUTION_NAME}\" AND (logName:\"stdout\" OR logName:\"stderr\")"

EXPECTED_MIN_ENTRIES=18
for attempt in 1 2 3 4 5 6; do
  sleep 5
  gcloud logging read "${FILTER}" \
    --project="${PROJECT_ID}" \
    --order=asc \
    --limit=100 \
    --format=json > "${OUT_FILE}"

  COUNT="$(grep -c '"logName"' "${OUT_FILE}" || true)"
  echo "    attempt ${attempt}: ${COUNT} entries"
  if [[ "${COUNT}" -ge "${EXPECTED_MIN_ENTRIES}" ]]; then
    break
  fi
done

go run . -verify -input "${OUT_FILE}"
