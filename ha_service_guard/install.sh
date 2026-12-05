#!/bin/bash
# 宝塔插件安装/卸载脚本。只准备目录与配置，不启动、不停止任何服务。
set -euo pipefail

PLUGIN_DIR="/www/server/panel/plugin/ha_service_guard"
CONFIG="${PLUGIN_DIR}/config.json"
BT_PYTHON="${BT_PYTHON:-/www/server/panel/pyenv/bin/python}"
if [ ! -x "${BT_PYTHON}" ]; then
  BT_PYTHON="$(command -v python3)"
fi

Install() {
  echo "==> 准备 ${PLUGIN_DIR}"
  mkdir -p "${PLUGIN_DIR}/logs" "${PLUGIN_DIR}/run/nonces" "${PLUGIN_DIR}/run/results" "${PLUGIN_DIR}/run/locks"
  chmod 700 "${PLUGIN_DIR}/logs" "${PLUGIN_DIR}/run" "${PLUGIN_DIR}/run/nonces" "${PLUGIN_DIR}/run/results" "${PLUGIN_DIR}/run/locks"

  if [ ! -f "${CONFIG}" ]; then
    echo "==> 初始化配置与 secret"
    "${BT_PYTHON}" "${PLUGIN_DIR}/cli.py" --config "${CONFIG}" init-config
  else
    echo "==> 配置已存在，保留不覆盖"
  fi
  chmod 600 "${CONFIG}"

  echo "==> 只读自检"
  "${BT_PYTHON}" "${PLUGIN_DIR}/cli.py" --config "${CONFIG}" ping || true
  echo "==> 安装完成；HTTP 模式默认关闭，未启动或停止任何服务"
}

Uninstall() {
  echo "==> 卸载插件目录；不会停止任何服务"
  rm -rf "${PLUGIN_DIR}"
}

case "${1:-}" in
  install) Install ;;
  uninstall) Uninstall ;;
  *)
    echo "用法: $0 install|uninstall" >&2
    exit 1
    ;;
esac
