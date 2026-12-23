#!/usr/bin/env bash
# Builds the server, twinr's Rust client, its Node package and its Python wheel, installs the other
# clients into $BENCH_ENV at pinned versions from prebuilt wheels and npm packages, then runs
# bench/run.py with any arguments given.
set -euo pipefail
bench="$(cd "$(dirname "$0")" && pwd)"
env_dir="${BENCH_ENV:-/tmp/bench-env}"
python="${BENCH_PYTHON:-3.13}"

# Every Python client runs on the same CPython: asyncio alone differs by tens of percent between
# minor versions. A venv on another version is made again.
fresh_venv() {
  if ! "$1/bin/python" -c 'import sys; raise SystemExit(sys.argv[1] != "%d.%d" % sys.version_info[:2])' "$python" 2>/dev/null; then
    rm -rf "$1"
    uv venv --quiet --python "$python" "$1"
    return 0
  fi
  return 1
}

[ -f "$bench/Cargo.lock" ] || cp "$bench/../Cargo.lock" "$bench/Cargo.lock"
cd "$bench/.."
cargo xtask boringssl
CARGO_TARGET_DIR="$bench/../target" cargo build --release --quiet \
  --manifest-path "$bench/Cargo.toml" -p bench-server -p twinr-bench -p leyline-bench -p wreq-bench

(cd "$bench/../packages/node" && npm install --silent --no-audit --no-fund && npm run --silent build)
fresh_venv "$env_dir/twinr" || true
rm -rf "$env_dir/wheels"
maturin build --release --quiet --manifest-path "$bench/../packages/python/Cargo.toml" --out "$env_dir/wheels"
uv pip install --quiet --reinstall --python "$env_dir/twinr/bin/python" "$env_dir"/wheels/twinr-*.whl

for pinned in curl_cffi==0.17.1 wreq==0.13.0 primp==2.0.2; do
  name="${pinned%%==*}"
  if fresh_venv "$env_dir/$name"; then
    uv pip install --quiet --only-binary :all: --python "$env_dir/$name/bin/python" "$pinned"
  fi
done
if [ ! -d "$env_dir/wreq-js/node_modules/wreq-js" ]; then
  mkdir -p "$env_dir/wreq-js"
  npm install --silent --no-audit --no-fund --prefix "$env_dir/wreq-js" wreq-js@3.3.0
fi

BENCH_ENV="$env_dir" python3 "$bench/run.py" "$@"
