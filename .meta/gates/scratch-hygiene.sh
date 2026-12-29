#!/usr/bin/env bash
# ============================================================
# scratch-hygiene.sh —— 实例卫生门：.scratch/ 临时产物边界
# 只拦三类可判违例：
#   (a) .scratch/ 下有被 Git 跟踪的文件
#   (b) 根 .gitignore 缺 `.scratch/` 声明
#   (c) CI / 发布链脚本引用 .scratch
# 「平铺在源码旁」是 review 项，本门不覆盖。
# 零旗标；-h|--help 打印用法；未知参数 exit 1（fail-closed）。只读：不写任何文件。
# ============================================================
set -u
for a in "$@"; do
  case "$a" in
    -h|--help)
      printf '%s\n' '用法：bash .meta/gates/scratch-hygiene.sh   （零旗标）' '退出码：0 通过；1 违例或参数错误。'
      exit 0 ;;
    *)
      printf 'scratch-hygiene: FAIL 未知参数：%s（本脚本零旗标；--help 看用法）\n' "$a" >&2
      exit 1 ;;
  esac
done

ROOT=$(cd "$(dirname "$0")/../.." && pwd) || { echo "scratch-hygiene: FAIL 无法解析仓库根" >&2; exit 1; }
cd "$ROOT" || exit 1

fail=0

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  tracked=$(git ls-files -- .scratch 2>/dev/null || true)
  if [ -n "$tracked" ]; then
    printf 'scratch-hygiene: FAIL .scratch/ 下有被 Git 跟踪的文件（临时产物不入版本控制）：\n%s\n' "$tracked" >&2
    fail=1
  fi
else
  printf 'scratch-hygiene: FAIL 不在 git 工作树内（不可判定 = fail-closed）\n' >&2
  fail=1
fi

if [ ! -f .gitignore ] || ! grep -qE '^[[:space:]]*/?\.scratch/?[[:space:]]*$' .gitignore; then
  printf 'scratch-hygiene: FAIL 根 .gitignore 缺 `.scratch/` 声明\n' >&2
  fail=1
fi

hits=""
for dir in .github/workflows scripts; do
  [ -d "$dir" ] || continue
  h=$(grep -rIn --exclude-dir=node_modules '\.scratch' "$dir" 2>/dev/null || true)
  [ -n "$h" ] && hits="${hits}${h}\n"
done
if [ -n "$hits" ]; then
  printf 'scratch-hygiene: FAIL CI/发布链引用 .scratch（临时产物不得进入发布路径）：\n%b' "$hits" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo 'scratch-hygiene: 未通过（见上方 FAIL）' >&2
  exit 1
fi
echo 'scratch-hygiene: 通过（.scratch 未被跟踪 / .gitignore 已声明 / 发布链无引用）'
exit 0
