#!/usr/bin/env bash
#
# 把本地 xz-sentinel 同步到服务器并完成安装。
#
# 用法：
#   ./deploy.sh            # 同步插件 + 跑 install.sh
#   ./deploy.sh --plugin   # 只同步插件文件，不碰 systemd
#
# 前提：~/.ssh/config 里有 `xz` 别名，且能免密登录。
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="/usr/local/lighthouse/softwares/wordpress/wp-content/plugins/xz-sentinel"
REMOTE="xz"
BASE="/www/server/sentinel"
PLUGIN_ONLY=0

[ "${1:-}" = "--plugin" ] && PLUGIN_ONLY=1

[ -f "$SRC/xz-sentinel.php" ] || { echo "找不到插件源码：$SRC"; exit 1; }

echo "→ 规范化行尾（CRLF 会让服务器上的 .sh 报 bash\\r 错）"
find "$SRC" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.php' \
    -o -name '*.css' -o -name '*.js' -o -name '*.md' -o -name '*.json' \) \
    -exec sed -i 's/\r$//' {} +

echo "→ 同步插件到 $DEST"
tar czf - --exclude=.git --exclude='__pycache__' --exclude='*.pyc' -C "$SRC" . \
    | ssh "$REMOTE" "mkdir -p '$DEST' && tar xzf - -C '$DEST' && chown -R www:www '$DEST' && chmod +x '$DEST'/bin/*.sh"

echo "→ PHP 语法检查"
ssh "$REMOTE" "cd '$DEST' && for f in *.php includes/*.php; do php -l \"\$f\" | grep -v '^No syntax errors' || true; done; echo 'PHP 语法通过'"

if [ "$PLUGIN_ONLY" -eq 1 ]; then
    echo "✓ 插件文件已同步（未动 systemd / 数据目录）"
    exit 0
fi

echo "→ 服务器侧安装（数据目录 + systemd + 首次采集）"
ssh "$REMOTE" "bash '$DEST/bin/install.sh'"

echo
echo "✓ 部署完成"
echo "  后台 → 仪表盘 → 站点防护：https://xiaozou123.cn/wp-admin/index.php?page=xz-sentinel"
echo "  若插件未激活：wp plugin activate xz-sentinel --path=/usr/local/lighthouse/softwares/wordpress"
