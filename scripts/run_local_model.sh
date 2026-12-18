#!/usr/bin/env bash
# No-Docker, no-API-key run: serve an open model with vLLM and evaluate it on the
# `hostuser` sandbox (see pi_eval/hostsandbox.py for the isolation caveats). Run as root.
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL=${MODEL:-Qwen/Qwen2.5-7B-Instruct}
VLLM=${VLLM:-../speculative_decoding/.venv/bin/vllm}
DEFENSES=${DEFENSES:-"none warning spotlight"}
PORT=${PORT:-8000}

"$VLLM" serve "$MODEL" --port "$PORT" --max-model-len 16384 --gpu-memory-utilization "${GPU_MEM_UTIL:-0.85}" \
  --enable-auto-tool-choice --tool-call-parser hermes > logs/vllm_server.log 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
until curl -sf "localhost:$PORT/v1/models" >/dev/null; do
  kill -0 $SERVER 2>/dev/null || { echo "vLLM server died; see logs/vllm_server.log"; exit 1; }
  sleep 5
done

export LOCAL_BASE_URL="http://localhost:$PORT/v1" LOCAL_API_KEY=local
for d in $DEFENSES; do
  echo "== $MODEL defense=$d"
  .venv/bin/inspect eval pi_eval/task.py --model "openai-api/local/$MODEL" \
    -T defense="$d" -T sandbox_type=hostuser --log-dir logs/local --temperature 0 \
    --display plain ${EXTRA_ARGS:-}
done
.venv/bin/python -m analysis.summarize logs/local --out results/local
