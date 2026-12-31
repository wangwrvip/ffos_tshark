#!/usr/bin/env bash
# 将指定架构的构建产物暂存后打包为 .opkg，不覆盖本机构建。
# 用法：scripts/pack-arch.sh <amd64|arm64> <output.opkg>
# 依赖 build/linux-<arch>/{bin/server,bin/{tshark,dumpcap,capinfos,mergecap},lib,share/wireshark}
# 已由 make build-linux-<arch> 生成。
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "用法：$0 <amd64|arm64> <output.opkg>" >&2
  exit 1
fi

ARCH="$1"
OUTPUT="$2"
case "${ARCH}" in
  amd64|arm64) ;;
  *)
    echo "错误：不支持的架构：${ARCH}" >&2
    exit 1
    ;;
esac

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${ROOT_DIR}/build/linux-${ARCH}"
STAGE_DIR="${ROOT_DIR}/build/stage-linux-${ARCH}"
case "${OUTPUT}" in
  /*) OUT_ABS="${OUTPUT}" ;;
  *) OUT_ABS="${ROOT_DIR}/${OUTPUT}" ;;
esac

for f in server tshark dumpcap capinfos mergecap; do
  if [ ! -x "${BIN_DIR}/bin/${f}" ]; then
    echo "错误：${BIN_DIR}/bin/${f} 缺失或不可执行，请先执行 make build-linux-${ARCH}" >&2
    exit 1
  fi
done
if [ ! -d "${BIN_DIR}/lib" ] || [ ! -d "${BIN_DIR}/share/wireshark" ]; then
  echo "错误：${BIN_DIR} 缺少 lib/ 或 share/wireshark/，请先执行 make build-linux-${ARCH}" >&2
  exit 1
fi
for lic in LICENSE.tshark LICENSE.wireshark-common; do
  if [ ! -f "${BIN_DIR}/${lic}" ]; then
    echo "错误：${BIN_DIR} 缺少 ${lic}，请先执行 make build-linux-${ARCH}" >&2
    exit 1
  fi
done

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/lib" "${STAGE_DIR}/share"
# 暂存目录同样只保留运行时白名单（pack-app.sh 会再按白名单筛选一次）：
# manifest.json、icon.svg、ui/、app-key.json（若存在）、bin/{server,tshark,dumpcap,capinfos,mergecap}、
# lib/、share/wireshark/、LICENSE.tshark、LICENSE.wireshark-common。
cp "${ROOT_DIR}/manifest.json" "${ROOT_DIR}/icon.svg" "${STAGE_DIR}/"
cp -R "${ROOT_DIR}/ui" "${STAGE_DIR}/ui"
if [ -f "${ROOT_DIR}/app-key.json" ]; then cp "${ROOT_DIR}/app-key.json" "${STAGE_DIR}/"; fi
cp "${BIN_DIR}/LICENSE.tshark" "${STAGE_DIR}/LICENSE.tshark"
cp "${BIN_DIR}/LICENSE.wireshark-common" "${STAGE_DIR}/LICENSE.wireshark-common"
cp "${BIN_DIR}/bin/server" "${STAGE_DIR}/bin/server"
for f in tshark dumpcap capinfos mergecap; do
  cp "${BIN_DIR}/bin/${f}" "${STAGE_DIR}/bin/${f}"
done
chmod 0755 "${STAGE_DIR}/bin/"*
cp -RL "${BIN_DIR}/lib/." "${STAGE_DIR}/lib/"
cp -RL "${BIN_DIR}/share/wireshark" "${STAGE_DIR}/share/wireshark"

"${ROOT_DIR}/scripts/pack-app.sh" "${STAGE_DIR}" "${OUT_ABS}"
