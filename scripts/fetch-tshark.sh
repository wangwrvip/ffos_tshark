#!/usr/bin/env bash
# 下载并解包 Ubuntu noble 的 tshark 运行时到 third_party/tshark/v<版本>/linux-<架构>/。
#
# 产物目录结构（相对应用根）：
#   third_party/tshark/v<版本>/linux-<架构>/bin/{tshark,dumpcap,capinfos,mergecap}
#   third_party/tshark/v<版本>/linux-<架构>/lib/*.so*        （二进制 NEEDED 闭包中除系统基础库外的依赖库）
#   third_party/tshark/v<版本>/linux-<架构>/share/wireshark/ （协议/字段/值表数据）
#   third_party/tshark/v<版本>/linux-<架构>/LICENSE           （wireshark 版权与许可说明）
#
# 做法：在项目内临时 apt 目录（.tmp/tshark-fetch/<arch>/）用非 root 的 apt-get 下载
# tshark 及其依赖 deb，dpkg-deb 解包后用 readelf 计算 4 个可执行文件的 NEEDED 闭包，
# 只复制闭包内且非系统基础库（libc/libm/libstdc++/libgcc_s/libresolv）的共享库；
# 系统基础库由目标系统提供，不随包分发。
#
# 用法：scripts/fetch-tshark.sh <amd64|arm64>
# 环境变量：TSHARK_MIRROR 可覆盖 apt 源（默认 amd64 用 USTC ubuntu，arm64 用 USTC ubuntu-ports）。
# 已完整安装且校验通过时直接跳过；校验失败会重新构建。
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "用法：$0 <amd64|arm64>" >&2
  exit 1
fi

ARCH="$1"
case "${ARCH}" in
  amd64|arm64) ;;
  *)
    echo "错误：不支持的架构：${ARCH}（仅支持 amd64/arm64）" >&2
    exit 1
    ;;
esac

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TSHARK_VERSION="4.2.2"
DEST_DIR="${ROOT_DIR}/third_party/tshark/v${TSHARK_VERSION}/linux-${ARCH}"
WORK_DIR="${ROOT_DIR}/.tmp/tshark-fetch/${ARCH}"
# apt 源：arm64 只能从 ubuntu-ports 取包；amd64 用普通 ubuntu 源。
default_mirror="http://mirrors.ustc.edu.cn/ubuntu"
if [ "${ARCH}" = "arm64" ]; then
  default_mirror="http://mirrors.ustc.edu.cn/ubuntu-ports"
fi
MIRROR="${TSHARK_MIRROR:-${default_mirror}}"

# 系统基础库由目标系统提供（glibc/libm/编译器运行时），不随包分发。
is_system_baseline() {
  case "$1" in
    libc.so.*|libm.so.*|libstdc++.so.*|libgcc_s.so.*|libresolv.so.*|libpthread.so.*|libdl.so.*|librt.so.*|ld-linux*.so.*)
      return 0 ;;
    *)
      return 1 ;;
  esac
}

# 已构建且文件齐全时跳过；校验标记存在时直接返回。
if [ -x "${DEST_DIR}/bin/tshark" ] && [ -x "${DEST_DIR}/bin/dumpcap" ] && \
   [ -x "${DEST_DIR}/bin/capinfos" ] && [ -x "${DEST_DIR}/bin/mergecap" ] && \
   [ -d "${DEST_DIR}/share/wireshark" ] && [ -f "${DEST_DIR}/.ok" ]; then
  echo "tshark ${TSHARK_VERSION} ${ARCH} 已存在：${DEST_DIR}"
  exit 0
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/apt/etc/apt" "${WORK_DIR}/apt/var/lib/apt/lists/partial" \
  "${WORK_DIR}/apt/var/cache/apt/archives/partial" "${WORK_DIR}/apt/var/lib/dpkg" \
  "${WORK_DIR}/extract" "${DEST_DIR}/bin" "${DEST_DIR}/lib" "${DEST_DIR}/share"
touch "${WORK_DIR}/apt/var/lib/dpkg/status"

# 使用项目内临时 apt 目录：不触碰系统 apt 数据库，不要求 root。
cat > "${WORK_DIR}/apt/etc/apt/sources.list" <<EOF
deb [arch=${ARCH}] ${MIRROR} noble main universe
EOF

APT_COMMON=(
  -o "Dir=${WORK_DIR}/apt"
  -o "Dir::Etc::sourcelist=${WORK_DIR}/apt/etc/apt/sources.list"
  -o "Dir::Etc::sourceparts=-"
  -o "Dir::State::status=${WORK_DIR}/apt/var/lib/dpkg/status"
  -o "APT::Architecture=${ARCH}"
  -o "APT::Architectures=${ARCH}"
  -o "Acquire::AllowInsecureRepositories=true"
  -o "APT::Get::AllowUnauthenticated=true"
  -o "Acquire::Languages=none"
)

echo "更新 ${ARCH} 软件包索引：${MIRROR}"
apt-get "${APT_COMMON[@]}" update >/dev/null 2>&1 || true

echo "下载 ${ARCH} tshark 及依赖 deb..."
apt-get "${APT_COMMON[@]}" install --download-only -y --no-install-recommends tshark >/dev/null

shopt -s nullglob
debs=("${WORK_DIR}/apt/var/cache/apt/archives/"*.deb)
if [ "${#debs[@]}" -eq 0 ]; then
  echo "错误：未下载到任何 deb 包（检查网络与 TSHARK_MIRROR）" >&2
  exit 1
fi
for deb in "${debs[@]}"; do
  dpkg-deb -x "${deb}" "${WORK_DIR}/extract"
done

# 复制 4 个可执行文件（tshark 分析、dumpcap 采集、capinfos 信息、mergecap 合并）。
for b in tshark dumpcap capinfos mergecap; do
  src="${WORK_DIR}/extract/usr/bin/${b}"
  if [ ! -x "${src}" ]; then
    echo "错误：解包目录缺少可执行文件 ${b}" >&2
    exit 1
  fi
  install -m 0755 "${src}" "${DEST_DIR}/bin/${b}"
done

# 在解包目录中查找共享库真实文件：优先普通文件，其次解析相对符号链接。
find_real_lib() {
  local soname="$1" candidate target
  candidate="$(find "${WORK_DIR}/extract/usr/lib" "${WORK_DIR}/extract/lib" -maxdepth 3 -type f -name "${soname}" 2>/dev/null | head -1 || true)"
  if [ -z "${candidate}" ]; then
    candidate="$(find "${WORK_DIR}/extract/usr/lib" "${WORK_DIR}/extract/lib" -maxdepth 3 -type l -name "${soname}" 2>/dev/null | head -1 || true)"
    if [ -n "${candidate}" ]; then
      target="$(readlink "${candidate}")"
      case "${target}" in
        /*) candidate="" ;;
        *) candidate="$(dirname "${candidate}")/${target}" ;;
      esac
      # 再次解析一级符号链接（常见为 soname -> 完整版本文件名）。
      if [ -L "${candidate}" ]; then
        target="$(readlink "${candidate}")"
        case "${target}" in
          /*) candidate="" ;;
          *) candidate="$(dirname "${candidate}")/${target}" ;;
        esac
      fi
    fi
  fi
  if [ -n "${candidate}" ] && [ -f "${candidate}" ]; then
    printf '%s\n' "${candidate}"
  fi
}

# 计算 NEEDED 闭包：从 4 个可执行文件出发，递归复制依赖库到 DEST/lib。
declare -A seen=()
queue=()
for b in tshark dumpcap capinfos mergecap; do
  while IFS= read -r so; do
    [ -n "${so}" ] || continue
    queue+=("${so}")
  done < <(readelf -d "${DEST_DIR}/bin/${b}" | sed -n 's/.*NEEDED.*\[\(.*\)\].*/\1/p')
done
while [ "${#queue[@]}" -gt 0 ]; do
  so="${queue[0]}"
  queue=("${queue[@]:1}")
  if [ -n "${seen[${so}]+x}" ]; then continue; fi
  seen["${so}"]=1
  if is_system_baseline "${so}"; then continue; fi
  if [ -f "${DEST_DIR}/lib/${so}" ]; then
    src="${DEST_DIR}/lib/${so}"
  else
    src="$(find_real_lib "${so}")"
    if [ -z "${src}" ]; then
      echo "错误：解包目录中找不到依赖库 ${so}" >&2
      exit 1
    fi
    cp -L "${src}" "${DEST_DIR}/lib/${so}"
  fi
  while IFS= read -r next; do
    [ -n "${next}" ] || continue
    queue+=("${next}")
  done < <(readelf -d "${src}" | sed -n 's/.*NEEDED.*\[\(.*\)\].*/\1/p')
done

# 数据目录：协议/字段/值表（WIRESHARK_DATA_DIR 指向此目录）。
if [ -d "${WORK_DIR}/extract/usr/share/wireshark" ]; then
  cp -RL "${WORK_DIR}/extract/usr/share/wireshark/." "${DEST_DIR}/share/wireshark/"
else
  echo "错误：解包目录缺少 share/wireshark 数据目录" >&2
  exit 1
fi

# 许可与版权说明（wireshark 为 GPL-2.0-or-later）。
for doc in tshark wireshark-common; do
  if [ -f "${WORK_DIR}/extract/usr/share/doc/${doc}/copyright" ]; then
    cp "${WORK_DIR}/extract/usr/share/doc/${doc}/copyright" "${DEST_DIR}/LICENSE.${doc}"
  fi
done

# 清理临时下载与解包目录，只保留最终产物。
rm -rf "${WORK_DIR}"
date -u +%Y-%m-%dT%H:%M:%SZ > "${DEST_DIR}/.ok"

echo "tshark ${TSHARK_VERSION} ${ARCH} 已生成：${DEST_DIR}"
du -sh "${DEST_DIR}/bin" "${DEST_DIR}/lib" "${DEST_DIR}/share" 2>/dev/null || true
