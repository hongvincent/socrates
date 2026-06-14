#!/usr/bin/env bash
set -euo pipefail
python3 src/socrates/data/generate.py
python3 src/socrates/data/parse.py
python3 src/socrates/eval/run_experiments.py
