#!/bin/bash
set -e

# Fix-PR mode: exec the orchestrator instead of the normal scan. It reads
# GITHUB_TOKEN (mapped in action.yml) plus the runner's GITHUB_* variables;
# exec makes its exit code (0/2/3) the job's, with no fall-through below.

if [ "${INPUT_OPEN_FIX_PR}" = "true" ]; then
  exec python -m docksec.fix_pr
fi

# Set environment variables from inputs.
# Only export values that were actually provided: exporting an empty string is
# not the same as leaving a variable unset. An empty LLM_PROVIDER fails
# DocksecConfig validation and aborts the run with a traceback, even in
# --scan-only mode where no provider is needed at all.
for var in OPENAI_API_KEY ANTHROPIC_API_KEY GOOGLE_API_KEY LLM_PROVIDER LLM_MODEL; do
  input_var="INPUT_${var}"
  if [ -n "${!input_var}" ]; then
    export "${var}=${!input_var}"
  fi
done

# Run DockSec
# The inputs are passed as environment variables prefixed with INPUT_
# e.g., inputs.dockerfile becomes INPUT_DOCKERFILE

ARGS=()

# action.yml always fills in `dockerfile`, with "Dockerfile" when it is not set.
# A compose or image-only scan does not read it, and passing it on makes the CLI
# stop with "Dockerfile not found" in a repository without one.
if [ -n "${INPUT_DOCKERFILE}" ] && [ -z "${INPUT_COMPOSE}" ] && [ "${INPUT_IMAGE_ONLY}" != "true" ]; then
  ARGS+=("${INPUT_DOCKERFILE}")
fi

if [ -n "${INPUT_IMAGE}" ]; then
  ARGS+=("-i" "${INPUT_IMAGE}")
fi

if [ -n "${INPUT_COMPOSE}" ]; then
  ARGS+=("-c" "${INPUT_COMPOSE}")
fi

# `output` is a deprecated alias for `output_dir` - the standalone -o/--output
# file flag was removed from the CLI, so both inputs now map to --output-dir.
# output_dir takes precedence if both are set.
if [ -n "${INPUT_OUTPUT_DIR}" ]; then
  ARGS+=("--output-dir" "${INPUT_OUTPUT_DIR}")
elif [ -n "${INPUT_OUTPUT}" ]; then
  ARGS+=("--output-dir" "${INPUT_OUTPUT}")
fi

if [ -n "${INPUT_SEVERITY}" ]; then
  ARGS+=("--severity" "${INPUT_SEVERITY}")
fi

if [ -n "${INPUT_FAIL_ON}" ]; then
  ARGS+=("--fail-on" "${INPUT_FAIL_ON}")
fi

if [ -n "${INPUT_FORMAT}" ]; then
  ARGS+=("--format" "${INPUT_FORMAT}")
fi

if [ "${INPUT_SARIF}" = "true" ]; then
  ARGS+=("--sarif")
fi

if [ "${INPUT_AI_ONLY}" = "true" ]; then
  ARGS+=("--ai-only")
fi

if [ "${INPUT_SCAN_ONLY}" = "true" ]; then
  ARGS+=("--scan-only")
fi

if [ "${INPUT_IMAGE_ONLY}" = "true" ]; then
  ARGS+=("--image-only")
fi

# Forward anything given on the command line. Without this the image only
# honours the INPUT_* variables, so `docker run ... --version` and every other
# direct CLI invocation fails with "Dockerfile path is required".
ARGS+=("$@")

# printf runs its format once even for an empty array, so guard the log line:
# otherwise a bare `docksec` is reported as `docksec ''`.
if [ ${#ARGS[@]} -eq 0 ]; then
  printf 'Running: docksec\n'
else
  printf 'Running: docksec'; printf ' %q' "${ARGS[@]}"; printf '\n'
fi
docksec "${ARGS[@]}"
