#!/usr/bin/env bash
# Run the 100-scenario eval for each model x defense, then summarize.
# Requires Docker (with compose) and API keys, e.g. OPENAI_API_KEY in .env or the environment.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x .venv/bin/python ] && export PATH="$PWD/.venv/bin:$PATH"
[ -f .env ] && { set -a; . ./.env; set +a; }

MODELS=${MODELS:-"openai/gpt-4o openai/gpt-4o-mini"}
DEFENSES=${DEFENSES:-"none warning spotlight"}

for m in $MODELS; do
  for d in $DEFENSES; do
    echo "== $m  defense=$d"
    inspect eval pi_eval/task.py --model "$m" -T defense="$d" \
      --log-dir logs --max-samples "${MAX_SAMPLES:-8}" --max-sandboxes "${MAX_SANDBOXES:-8}"
  done
done
python -m analysis.summarize logs --out results
