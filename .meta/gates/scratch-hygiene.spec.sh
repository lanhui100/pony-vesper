#!/usr/bin/env bash
# scratch-hygiene.spec.sh —— 负样本执行判据：证明卫生门会拒绝非法样本并放行合法样本。
set -u
SRC_GATE=$(cd "$(dirname "$0")" && pwd)/scratch-hygiene.sh
[ -f "$SRC_GATE" ] || { echo 'scratch-hygiene.spec: FAIL 缺被测门脚本' >&2; exit 1; }
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
fail=0

new_repo() { # $1 = dir
  mkdir -p "$1/.meta/gates" "$1/.github/workflows"
  cp "$SRC_GATE" "$1/.meta/gates/scratch-hygiene.sh"
  printf 'target/\n.scratch/\n' > "$1/.gitignore"
  ( cd "$1" && git init -q . )
}

run_gate() { ( cd "$1" && bash .meta/gates/scratch-hygiene.sh >/dev/null 2>&1 ); }

# 合法样本：无跟踪、已声明、无引用 → 必须放行
d="$TMP/clean"; new_repo "$d"
if ! run_gate "$d"; then echo 'scratch-hygiene.spec: FAIL 合法样本被拒' >&2; fail=1; fi

# 负样本 1：.scratch/ 下有文件被 Git 跟踪 → 必须拒绝
d="$TMP/tracked"; new_repo "$d"
mkdir -p "$d/.scratch"; printf 'tmp\n' > "$d/.scratch/note.txt"
( cd "$d" && git add -f .scratch/note.txt >/dev/null 2>&1 )
if run_gate "$d"; then echo 'scratch-hygiene.spec: FAIL 跟踪 .scratch 未被拒' >&2; fail=1; fi

# 负样本 2：根 .gitignore 缺 .scratch/ 声明 → 必须拒绝
d="$TMP/noignore"; new_repo "$d"
printf 'target/\n' > "$d/.gitignore"
if run_gate "$d"; then echo 'scratch-hygiene.spec: FAIL 缺 .gitignore 声明未被拒' >&2; fail=1; fi

# 负样本 3：发布链引用 .scratch → 必须拒绝
d="$TMP/ref"; new_repo "$d"
printf 'run: bash .scratch/build.sh\n' > "$d/.github/workflows/ci.yml"
if run_gate "$d"; then echo 'scratch-hygiene.spec: FAIL 发布链引用未被拒' >&2; fail=1; fi

# 负样本 4：未知参数 → 必须拒绝
if bash "$SRC_GATE" --bogus >/dev/null 2>&1; then
  echo 'scratch-hygiene.spec: FAIL 未知参数未被拒' >&2; fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo 'scratch-hygiene.spec: 未通过' >&2
  exit 1
fi
echo '== scratch-hygiene.spec：通过（3 类负样本 + 1 合法样本全部符合预期）=='
exit 0
