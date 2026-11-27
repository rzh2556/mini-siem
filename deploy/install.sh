#!/usr/bin/env bash
# ============================================================
# Mini SIEM 裸机一键部署脚本（SQLite + 单进程，低负载方案）
#
# 特点：不依赖 Docker / Elasticsearch，内存占用通常在 100~200MB，
#       适合 1~2GB 内存的小型服务器。后端同时托管前端静态文件，
#       因此也不需要额外装 nginx。
#
# 支持系统：Alibaba Cloud Linux / CentOS / RHEL / Anolis / Rocky / Alma（dnf/yum）
#           Ubuntu / Debian（apt）
#
# 用法（在仓库根目录执行）：
#   sudo bash deploy/install.sh
#   sudo bash deploy/install.sh -y                 # 全部提示自动确认（适合脚本化部署）
#   sudo SERVICE_PORT=8889 bash deploy/install.sh
#   sudo INSTALL_DIR=/srv/mini-siem PYTHON_BIN=/usr/local/bin/python3.11 bash deploy/install.sh
#
# 可覆盖的环境变量：
#   INSTALL_DIR   安装目录，默认 /opt/mini-siem（会做 realpath 校验，拒绝 /、$HOME 等危险值）
#   SERVICE_PORT  监听端口，默认 8000；不传时沿用已有 .env 里的 SERVICE_PORT（保证重跑幂等），
#                 每次运行都会把实际端口写回 .env 并同步到 systemd unit
#   AGENT_TOKEN   采集令牌，默认随机生成
#   PYPI_MIRROR   pip 源，默认清华镜像（国内服务器下载快很多）
#   NPM_REGISTRY  npm 源，默认 npmmirror（构建前端时使用）
#   NODE_VERSION  自动安装 Node.js 时使用的版本，默认 20.19.0
#   PYTHON_BIN    指定 Python 解释器（>=3.10），默认自动探测
#   REBUILD_FRONTEND=1 强制重建前端（升级时源码比 dist 新会自动重建，这里用于强制重来一次）
#   MINI_SIEM_YES=1 等价于 -y
#
# 升级行为：检测到已有安装时，先把 data/ 与 .env 打包到 $INSTALL_DIR/backups/ 再覆盖程序文件；
#           备份失败会中止，不会继续覆盖。健康检查失败时会打印 journalctl 最近 40 行与排查命令。
#           dist/ 不在版本库里，git pull 只会更新源码，因此源码比 dist 新时会自动重建前端；
#           服务器没有 Node.js 且已有旧产物时，会明确提示「本次沿用旧界面」而不是静默跳过。
# 注意：本脚本依赖 systemd；容器/WSL 里没有 systemd 会直接报错，请改用 docker compose 部署。
#
# 执行流程：环境预检 → 备份 + 准备程序文件 → 准备前端 dist → 创建虚拟环境 →
#           写 .env → 导入自检 → 安装 systemd 服务 → 健康检查
# ============================================================
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/mini-siem}"
# 记录端口是否由用户在环境变量里显式指定：未指定时优先沿用已有 .env 中的
# SERVICE_PORT，避免「上次 SERVICE_PORT=8889 装好、这次不传端口重跑」被改回 8000。
SERVICE_PORT_FROM_ENV="${SERVICE_PORT:-}"
SERVICE_PORT="${SERVICE_PORT:-8000}"
PYPI_MIRROR="${PYPI_MIRROR:-https://pypi.tuna.tsinghua.edu.cn/simple}"
NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmmirror.com}"
NODE_VERSION="${NODE_VERSION:-20.19.0}"
PYTHON_BIN="${PYTHON_BIN:-}"
MIN_PYTHON_MAJOR=3
MIN_PYTHON_MINOR=10
SERVICE_USER="minisiem"
ASSUME_YES="${MINI_SIEM_YES:-}"
# guard_install_dir 会把它覆盖成 realpath 解析后的绝对路径（rm -rf 用这个值）
RESOLVED_INSTALL_DIR="${INSTALL_DIR}"

# 脚本所在目录的上一级就是仓库根目录
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PKG=""      # apt | dnf | yum
PYTHON=""   # 最终选定的 Python 解释器
SWAP_FILE="/swapfile-mini-siem"

log()  { echo -e "\033[32m[mini-siem]\033[0m $*"; }
warn() { echo -e "\033[33m[mini-siem]\033[0m $*"; }
step() { echo -e "\n\033[36m[mini-siem]\033[0m ===== $* ====="; }
die()  { echo -e "\033[31m[mini-siem] 错误：$*\033[0m" >&2; exit 1; }

# ---------- 安装目录安全守卫 ----------
# INSTALL_DIR 来自环境变量，后续要 rm -rf / chown -R；一旦误配成 /、$HOME 或空
# 字符串，会把系统或家目录整个删掉。所有破坏性操作前都必须先过这一关。
resolve_real_path() {
    local target="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath -m -- "${target}" 2>/dev/null && return 0
    fi
    if command -v readlink >/dev/null 2>&1; then
        readlink -f -- "${target}" 2>/dev/null && return 0
    fi
    return 1
}

guard_install_dir() {
    local raw="${INSTALL_DIR}" real="" home="${HOME:-}"
    [ -n "${raw}" ] || die "INSTALL_DIR 为空，拒绝继续（后续会删除/覆盖该目录）"
    [ "${#raw}" -ge 5 ] || die "INSTALL_DIR=${raw} 长度小于 5，疑似误配，已中止"
    [ "${raw}" != "/" ] || die "INSTALL_DIR 不能是根目录 /，已中止"
    if ! real="$(resolve_real_path "${raw}")" || [ -z "${real}" ]; then
        die "无法解析 INSTALL_DIR=${raw} 的真实路径，已中止"
    fi
    [ "${real}" != "/" ] || die "INSTALL_DIR 解析后是根目录 /，已中止"
    if [ -n "${home}" ]; then
        local home_real=""
        home_real="$(resolve_real_path "${home}" || echo "${home}")"
        [ "${real}" != "${home_real}" ] || die "INSTALL_DIR 不能是当前用户 HOME（${home}），已中止"
    fi
    case "${real}" in
        /bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/usr|/var)
            die "INSTALL_DIR=${real} 是系统目录，拒绝执行安装/删除操作" ;;
    esac
    RESOLVED_INSTALL_DIR="${real}"
    if [ "${real}" != "${raw}" ]; then
        log "INSTALL_DIR 真实路径：${real}"
    fi
}

# ---------- 升级前备份 ----------
# 升级会覆盖 backend/ 与 rules/，但 data/ 与 .env（令牌/密钥）必须保留。
# data/ 目录里现在有三类库，统一打包即可覆盖：
#   siem.db    日志与告警（WAL 模式下需连 -wal/-shm 一起复制，tar 整目录天然满足）
#   system.db  账号 / JWT 密钥 / 后台配置
#   ops.db     资产 / 工单 / 漏洞 / 情报 / 合规 / 知识库 / 审计
# 先打包再继续；打包失败就中止，宁可没升级也不能把用户数据弄丢。
backup_before_upgrade() {
    local stamp="" backup_file="" items=()
    [ -d "${INSTALL_DIR}" ] || return 0
    if [ ! -e "${INSTALL_DIR}/.env" ] && [ ! -d "${INSTALL_DIR}/data" ]; then
        log "未检测到已有安装（无 .env / data），跳过升级备份"
        return 0
    fi
    if ! mkdir -p "${INSTALL_DIR}/backups"; then
        die "无法创建备份目录 ${INSTALL_DIR}/backups，已中止升级（不会覆盖现有数据）"
    fi
    stamp="$(date +%Y%m%d-%H%M%S)"
    backup_file="${INSTALL_DIR}/backups/backup-${stamp}.tar.gz"
    if [ -d "${INSTALL_DIR}/data" ]; then
        items+=("data")
    fi
    if [ -f "${INSTALL_DIR}/.env" ]; then
        items+=(".env")
    fi
    # set -u 下空数组展开在旧 bash（<4.4）会报 unbound，这里显式兜底
    [ "${#items[@]}" -gt 0 ] || return 0
    log "升级前备份：${backup_file}（含 ${items[*]}）..."
    if ! tar -czf "${backup_file}" -C "${INSTALL_DIR}" "${items[@]}"; then
        rm -f "${backup_file}"
        die "升级前备份失败，已中止（不会覆盖现有 data/ 与 .env）。请检查磁盘空间与权限后重试"
    fi
    chmod 600 "${backup_file}" 2>/dev/null || true
    log "备份完成（回滚：tar -xzf ${backup_file} -C ${INSTALL_DIR}）"
}

# 端口是否被「当前的 mini-siem 服务」占用：服务 active 不等于它占着这个端口
# （可能刚启动失败，或端口其实被别的进程抢走），必须核对占用进程的 PID。
port_owned_by_mini_siem() {
    local port="$1" pid="" main_pid=""
    command -v ss >/dev/null 2>&1 || return 1
    pid="$(ss -ltnpH "sport = :${port}" 2>/dev/null | sed -n 's/.*pid=\([0-9]\{1,\}\).*/\1/p' | head -n 1)"
    [ -n "${pid}" ] || return 1
    if command -v systemctl >/dev/null 2>&1; then
        main_pid="$(systemctl show -p MainPID --value mini-siem 2>/dev/null || true)"
        if [ -n "${main_pid}" ] && [ "${main_pid}" != "0" ] && [ "${pid}" = "${main_pid}" ]; then
            return 0
        fi
    fi
    ps -p "${pid}" -o args= 2>/dev/null | grep -q 'uvicorn.*app\.main' && return 0
    return 1
}

# systemd 可用性：容器 / WSL 里没有 systemd，提前给清晰错误，
# 而不是把文件复制到一半、写 unit 时才莫名其妙失败。
ensure_systemd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        die "未找到 systemctl：当前环境没有 systemd，无法安装 mini-siem.service。容器内请改用 docker compose 部署（见 README）"
    fi
    if [ ! -d /run/systemd/system ]; then
        die "/run/systemd/system 不存在：systemd 没有作为 init 运行（常见于容器/WSL），无法安装系统服务。请改用 docker compose 部署"
    fi
}

# 失败时给出可复制的排查命令，而不是一句 die 了事
health_failure_report() {
    warn "服务已安装（systemd unit 已写入并 enable），但启动失败或健康检查未通过。"
    warn "最近 40 行日志："
    journalctl -u mini-siem -n 40 --no-pager 2>/dev/null | sed 's/^/    /' || true
    echo
    warn "手动排查命令："
    echo "    systemctl status mini-siem --no-pager -l"
    echo "    journalctl -u mini-siem -n 200 --no-pager"
    echo "    systemctl restart mini-siem && journalctl -u mini-siem -f"
    echo "    cat ${INSTALL_DIR}/.env"
    echo "    cd ${INSTALL_DIR}/backend && ${INSTALL_DIR}/venv/bin/python -c 'import app.main'"
    echo
    warn "修复后直接重跑本脚本即可（脚本幂等，不会覆盖已有数据）"
}

# ---------- 交互：默认 y，非交互（无 TTY / -y）时自动确认 ----------
ask() {
    # $1 提示语（不带 [Y/n]）；返回 0 = 同意
    local prompt="$1" reply=""
    if [ -n "${ASSUME_YES}" ] || [ ! -t 0 ]; then
        log "${prompt} [自动确认 y]"
        return 0
    fi
    printf '  ? %s [Y/n] ' "${prompt}"
    read -r reply || reply=""
    case "${reply}" in
        ""|y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

usage() {
    sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

# ---------- 包管理器 ----------
detect_pkg() {
    if command -v apt-get >/dev/null 2>&1; then
        PKG=apt
    elif command -v dnf >/dev/null 2>&1; then
        PKG=dnf
    elif command -v yum >/dev/null 2>&1; then
        PKG=yum
    else
        PKG=""
        warn "未识别的包管理器，缺失的依赖需要你手动安装"
    fi
    [ -n "${PKG}" ] && log "包管理器：${PKG}"
}

pkg_install() {
    [ -n "${PKG}" ] || return 1
    case "${PKG}" in
        apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" ;;
        dnf) dnf install -y -q "$@" ;;
        yum) yum install -y -q "$@" ;;
        *)   return 1 ;;
    esac
}

# ---------- Python 版本判断 ----------
version_ok() {
    # $1 解释器：是否为 3.10+
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

current_python_desc() {
    local c found=""
    for c in python3 python3.9 python3.8 python3.7 python3.6; do
        if command -v "${c}" >/dev/null 2>&1; then
            found="${found}  ${c} = $("${c}" -V 2>&1)"
        fi
    done
    echo "${found:-  （未检测到任何 python3）}"
}

find_python() {
    local candidate
    if [ -n "${PYTHON_BIN}" ]; then
        if version_ok "${PYTHON_BIN}"; then
            echo "${PYTHON_BIN}"
            return 0
        fi
        warn "PYTHON_BIN=${PYTHON_BIN} 版本低于 3.10，已忽略"
    fi
    for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
        command -v "${candidate}" >/dev/null 2>&1 || continue
        if version_ok "${candidate}"; then
            echo "${candidate}"
            return 0
        fi
    done
    return 1
}

install_python_pkgs() {
    local p
    for p in python3.11 python3.12 python3.10; do
        log "尝试用 ${PKG} 安装 ${p} ..."
        case "${PKG}" in
            apt)
                pkg_install "${p}" "${p}-venv" || pkg_install "${p}" || true
                ;;
            *)
                pkg_install "${p}" || true
                ;;
        esac
        if command -v "${p}" >/dev/null 2>&1; then
            log "已安装 ${p}：$("${p}" -V 2>&1)"
            return 0
        fi
    done
    return 1
}

build_python_from_source() {
    local ver="3.11.9" tmp="" base url
    log "准备从源码编译 Python ${ver}（约 5~15 分钟，取决于 CPU）..."
    case "${PKG}" in
        apt)
            pkg_install build-essential libssl-dev zlib1g-dev libbz2-dev libffi-dev \
                        libreadline-dev libsqlite3-dev liblzma-dev xz-utils || return 1
            ;;
        *)
            pkg_install gcc make openssl-devel bzip2-devel libffi-devel zlib-devel \
                        readline-devel sqlite-devel xz-devel || return 1
            ;;
    esac
    tmp="$(mktemp -d)"
    for base in "https://mirrors.huaweicloud.com/python/${ver}" "https://www.python.org/ftp/python/${ver}"; do
        url="${base}/Python-${ver}.tar.xz"
        log "下载 ${url}"
        if curl -fsSL --connect-timeout 20 -o "${tmp}/python.tar.xz" "${url}"; then
            break
        fi
    done
    if [ ! -s "${tmp}/python.tar.xz" ]; then
        warn "Python 源码包下载失败"
        rm -rf "${tmp}"
        return 1
    fi
    tar -xJf "${tmp}/python.tar.xz" -C "${tmp}" || { rm -rf "${tmp}"; return 1; }
    (
        cd "${tmp}/Python-${ver}"
        ./configure --prefix=/usr/local --with-ensurepip=install >/dev/null
        make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
        make altinstall >/dev/null
    ) || { rm -rf "${tmp}"; return 1; }
    rm -rf "${tmp}"
    hash -r
    command -v python3.11 >/dev/null 2>&1
}

ensure_python() {
    local found=""
    if found="$(find_python)"; then
        PYTHON="${found}"
        log "Python 解释器：${PYTHON}（$("${PYTHON}" -V 2>&1)）"
        return 0
    fi

    warn "未找到 Python >= ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}。"
    warn "本项目代码使用 list[str] / str | None 等新语法，用 3.8、3.9 会装得上但启动即崩。"
    warn "当前系统里的 Python："
    current_python_desc | sed 's/^/    /'

    ask "是否现在安装 Python ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}+（推荐 3.11）？" \
        || die "请先安装 Python 3.10+ 后重试，或用 PYTHON_BIN=/path/to/python3.11 指定解释器"

    if install_python_pkgs && found="$(find_python)"; then
        PYTHON="${found}"
        log "Python 就绪：$("${PYTHON}" -V 2>&1)"
        return 0
    fi

    if [ "${PKG}" = "apt" ]; then
        if ask "系统仓库里没有可用的 Python 3.11，是否添加 deadsnakes PPA 安装？"; then
            pkg_install software-properties-common || true
            if add-apt-repository -y ppa:deadsnakes/ppa >/dev/null 2>&1; then
                DEBIAN_FRONTEND=noninteractive apt-get update -y -q >/dev/null 2>&1 || true
                pkg_install python3.11 python3.11-venv python3.11-dev || true
                if found="$(find_python)"; then
                    PYTHON="${found}"
                    log "Python 就绪：$("${PYTHON}" -V 2>&1)"
                    return 0
                fi
            fi
            warn "deadsnakes PPA 安装未成功"
        fi
    fi

    ask "是否从源码编译安装 Python 3.11（耗时较长，需 gcc 与 make）？" \
        || die "请手动安装 Python 3.10+ 后重试（CentOS 7 等老系统建议直接升级到 Alma/Rocky 9 或 Ubuntu 22.04）"
    build_python_from_source && found="$(find_python)" \
        || die "Python 源码编译失败，请手动安装 3.10+ 后重试"
    PYTHON="${found}"
    log "Python 就绪：$("${PYTHON}" -V 2>&1)"
}

# ---------- 基础命令 ----------
ensure_base_packages() {
    local missing="" c
    for c in curl tar gzip; do
        command -v "${c}" >/dev/null 2>&1 || missing="${missing} ${c}"
    done
    if [ -z "${missing}" ]; then
        return 0
    fi
    warn "缺少基础命令：${missing# }"
    ask "是否现在安装？" || die "缺少 ${missing# }，请手动安装后重试"
    if [ "${PKG}" = "apt" ]; then
        log "更新 apt 索引 ..."
        DEBIAN_FRONTEND=noninteractive apt-get update -y -q >/dev/null 2>&1 || warn "apt-get update 失败，继续尝试"
    fi
    # shellcheck disable=SC2086
    pkg_install ${missing} || die "安装 ${missing# } 失败，请手动安装后重试"
}

# ---------- 端口 ----------
port_busy() {
    local port="$1" out=""
    if command -v ss >/dev/null 2>&1; then
        out="$(ss -ltnH "sport = :${port}" 2>/dev/null | head -n 1)"
    elif command -v netstat >/dev/null 2>&1; then
        out="$(netstat -ltn 2>/dev/null | awk -v p=":${port}" '$4 ~ p"$" {print; exit}')"
    fi
    [ -n "${out}" ]
}

ensure_port() {
    local new_port=""
    while port_busy "${SERVICE_PORT}"; do
        # 不能只看「服务已 active」就跳过检测：服务 active 不一定占着这个端口，
        # 可能刚启动失败，或端口已被别的进程抢走。必须确认占用者就是本服务。
        if port_owned_by_mini_siem "${SERVICE_PORT}"; then
            log "端口 ${SERVICE_PORT} 由当前 mini-siem 服务占用（本次部署会重启它），继续"
            return 0
        fi
        warn "端口 ${SERVICE_PORT} 已被其它进程占用："
        ss -ltnp "sport = :${SERVICE_PORT}" 2>/dev/null | sed 's/^/    /' || true
        ask "是否换一个端口？" || die "请先释放端口 ${SERVICE_PORT}，或使用 SERVICE_PORT=<其它端口> 重新运行"
        printf '  ? 请输入新端口（1024-65535）: '
        read -r new_port || new_port=""
        if [ -z "${new_port}" ]; then
            die "未提供端口，部署中止"
        fi
        case "${new_port}" in
            *[!0-9]*) warn "端口必须是数字"; continue ;;
        esac
        if [ "${new_port}" -lt 1024 ] || [ "${new_port}" -gt 65535 ]; then
            warn "端口需在 1024-65535 之间"
            continue
        fi
        SERVICE_PORT="${new_port}"
    done
    log "端口 ${SERVICE_PORT} 可用"
}

# 重跑脚本且未显式传 SERVICE_PORT 时，沿用 .env 里记录的上次端口，
# 否则每次重跑都会把 systemd unit 的 --port 改回 8000，破坏幂等性。
load_env_port() {
    local existing=""
    if [ -n "${SERVICE_PORT_FROM_ENV}" ]; then
        return 0
    fi
    [ -f "${INSTALL_DIR}/.env" ] || return 0
    existing="$(sed -n 's/^SERVICE_PORT=\([0-9]\{1,\}\).*/\1/p' "${INSTALL_DIR}/.env" 2>/dev/null | tail -n 1)"
    [ -n "${existing}" ] || return 0
    if [ "${existing}" -ge 1 ] 2>/dev/null && [ "${existing}" -le 65535 ] 2>/dev/null; then
        SERVICE_PORT="${existing}"
        log "沿用 ${INSTALL_DIR}/.env 中的端口 SERVICE_PORT=${SERVICE_PORT}（显式传入 SERVICE_PORT=... 可覆盖）"
    fi
}

# ---------- 用户 / 目录 ----------
require_root() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 或 sudo 运行本脚本"
}

ensure_user() {
    if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
        log "创建系统用户 ${SERVICE_USER} ..."
        useradd --system --shell /sbin/nologin --home-dir "${INSTALL_DIR}" "${SERVICE_USER}" 2>/dev/null \
            || useradd --system --shell /usr/sbin/nologin --home-dir "${INSTALL_DIR}" "${SERVICE_USER}"
    fi
}

same_dir() {
    [ "$(cd "$1" 2>/dev/null && pwd -P)" = "$(cd "$2" 2>/dev/null && pwd -P)" ]
}

sync_backend() {
    mkdir -p "${INSTALL_DIR}"/{backend,rules,data,frontend,geoip}
    if same_dir "${SRC_DIR}" "${INSTALL_DIR}"; then
        # 同一目录时不能 cp 到自身，但仍要把内置规则同步到 RULES_DIR，
        # 否则升级后 RULES_DIR 可能是空的（一条规则都加载不到）。
        log "源码目录即安装目录（${INSTALL_DIR}），同步内置规则到 ${INSTALL_DIR}/rules ..."
        cp -a "${SRC_DIR}/backend/rules/." "${INSTALL_DIR}/rules/"
        return 0
    fi
    log "复制后端代码与规则到 ${INSTALL_DIR} ..."
    cp -a "${SRC_DIR}/backend/app" "${INSTALL_DIR}/backend/"
    cp -a "${SRC_DIR}/backend/requirements.txt" "${INSTALL_DIR}/backend/"
    # 忘记管理员密码时的重置工具
    cp -a "${SRC_DIR}/backend/reset_admin.py" "${INSTALL_DIR}/backend/"
    cp -a "${SRC_DIR}/backend/rules/." "${INSTALL_DIR}/rules/"
}

# ---------- Node.js ----------
node_major() {
    node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0
}

install_node_tarball() {
    local arch="" ver="" tmp="" base url
    case "$(uname -m)" in
        x86_64|amd64) arch="x64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) warn "暂不支持自动安装 Node.js 的架构：$(uname -m)"; return 1 ;;
    esac

    tmp="$(mktemp -d)"
    for ver in "${NODE_VERSION}" "20.19.0" "18.20.4"; do
        for base in "https://npmmirror.com/mirrors/node" "https://nodejs.org/dist"; do
            url="${base}/v${ver}/node-v${ver}-linux-${arch}.tar.gz"
            log "下载 ${url}"
            if curl -fsSL --connect-timeout 20 -o "${tmp}/node.tar.gz" "${url}"; then
                if tar -xzf "${tmp}/node.tar.gz" -C "${tmp}"; then
                    mkdir -p /usr/local/lib/nodejs
                    rm -rf "/usr/local/lib/nodejs/node-v${ver}-linux-${arch}"
                    if mv "${tmp}/node-v${ver}-linux-${arch}" /usr/local/lib/nodejs/; then
                        ln -sf "/usr/local/lib/nodejs/node-v${ver}-linux-${arch}/bin/node" /usr/local/bin/node || true
                        ln -sf "/usr/local/lib/nodejs/node-v${ver}-linux-${arch}/bin/npm" /usr/local/bin/npm || true
                        ln -sf "/usr/local/lib/nodejs/node-v${ver}-linux-${arch}/bin/npx" /usr/local/bin/npx || true
                        rm -rf "${tmp}"
                        hash -r
                        if command -v node >/dev/null 2>&1; then
                            log "Node.js 安装完成：$(node -v 2>&1)（npm $(npm -v 2>&1)）"
                            return 0
                        fi
                    else
                        warn "解压后移动到 /usr/local/lib/nodejs 失败"
                    fi
                fi
            fi
        done
    done
    rm -rf "${tmp}"
    return 1
}

ensure_node() {
    local major="0"
    if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
        major="$(node_major)"
        if [ "${major:-0}" -ge 18 ] 2>/dev/null; then
            log "Node.js $(node -v)（npm $(npm -v)）可用"
            return 0
        fi
        warn "Node.js $(node -v) 版本过低，vite 5 需要 >= 18"
    else
        warn "未检测到 Node.js / npm，无法在服务器上构建前端"
    fi

    ask "是否下载 Node.js ${NODE_VERSION} 官方二进制包安装到 /usr/local（免编译）？" || return 1
    if ! install_node_tarball; then
        if [ -n "${PKG}" ] && ask "二进制包下载失败，是否改用系统包管理器安装 nodejs？"; then
            pkg_install nodejs || warn "nodejs 安装失败"
        fi
    fi
    command -v node >/dev/null 2>&1 && [ "$(node_major)" -ge 18 ] 2>/dev/null
}

# ---------- 构建内存 ----------
ensure_build_memory() {
    local mem_mb=0 swap_mb=0 total=0
    [ -r /proc/meminfo ] || return 0
    mem_mb="$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo)"
    swap_mb="$(awk '/^SwapTotal:/{printf "%d", $2/1024}' /proc/meminfo)"
    total=$((mem_mb + swap_mb))
    if [ "${total}" -ge 1800 ]; then
        return 0
    fi
    warn "可用内存约 ${total}MB（物理 ${mem_mb}MB + swap ${swap_mb}MB），构建前端可能 OOM"
    ask "是否创建一个 1GB swap 文件再构建？" || {
        warn "已跳过 swap，若构建失败请手动加 swap 或改在本机构建后上传 dist"
        return 0
    }
    if [ ! -e "${SWAP_FILE}" ]; then
        fallocate -l 1G "${SWAP_FILE}" 2>/dev/null \
            || dd if=/dev/zero of="${SWAP_FILE}" bs=1M count=1024 status=none 2>/dev/null \
            || { warn "创建 ${SWAP_FILE} 失败"; return 0; }
        chmod 600 "${SWAP_FILE}"
        if ! mkswap "${SWAP_FILE}" >/dev/null 2>&1; then
            warn "mkswap 失败，删除临时文件"
            rm -f "${SWAP_FILE}"
            return 0
        fi
    fi
    if swapon "${SWAP_FILE}" 2>/dev/null; then
        grep -q "^${SWAP_FILE} " /etc/fstab 2>/dev/null || echo "${SWAP_FILE} none swap sw 0 0" >> /etc/fstab
        log "swap 已启用（${SWAP_FILE}，卸载：swapoff ${SWAP_FILE} && rm -f ${SWAP_FILE} 并删除 /etc/fstab 对应行）"
    else
        warn "swapon 失败（容器环境常见），继续尝试构建"
    fi
}

# ---------- 前端 ----------
build_frontend() {
    log "在前端目录构建（npm ci / npm run build）..."
    (
        cd "${SRC_DIR}/frontend"
        export NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=1024}"
        if ! npm ci --no-audit --no-fund --registry="${NPM_REGISTRY}"; then
            warn "npm ci 失败，改用 npm install 重试 ..."
            npm install --no-audit --no-fund --registry="${NPM_REGISTRY}"
        fi
        npm run build
    )
}

# 前端产物是否比源码旧。
# dist/ 在 .gitignore 里，git pull 不会更新它，只看「dist 是否存在」会把旧界面
# 当成最新产物复制过去，升级后用户看到的还是旧页面且没有任何提示。
frontend_is_stale() {
    local dist_index="${SRC_DIR}/frontend/dist/index.html"
    local watched=("${SRC_DIR}/frontend/src" "${SRC_DIR}/frontend/index.html" \
        "${SRC_DIR}/frontend/package.json" "${SRC_DIR}/frontend/vite.config.ts")
    [ -f "${dist_index}" ] || return 0
    [ -n "$(find "${watched[@]}" -newer "${dist_index}" -print -quit 2>/dev/null)" ]
}

prepare_frontend() {
    local dist_src="${SRC_DIR}/frontend/dist"
    local have_dist=0
    [ -f "${dist_src}/index.html" ] && have_dist=1

    if [ "${have_dist}" -eq 1 ] && [ "${REBUILD_FRONTEND:-0}" != "1" ] && ! frontend_is_stale; then
        log "已找到前端构建产物且不旧于源码：${dist_src}"
    else
        if [ "${have_dist}" -eq 1 ]; then
            if [ "${REBUILD_FRONTEND:-0}" = "1" ]; then
                warn "已指定 REBUILD_FRONTEND=1，强制重建前端"
            else
                warn "前端产物比源码旧（dist/ 不在版本库，git pull 不会更新它），需要重新构建"
            fi
        else
            warn "未找到 ${dist_src}/index.html"
            warn "仓库不包含构建产物（dist/ 在 .gitignore 中），需要在服务器上现构建，或本机构建后上传。"
        fi
        if ask "是否现在在服务器上构建前端（约 1~3 分钟）？"; then
            if ensure_node; then
                ensure_build_memory
                if ! build_frontend; then
                    die "前端构建失败，请查看上面的日志；也可改在本机构建后上传 frontend/dist 再重跑"
                fi
                [ -f "${dist_src}/index.html" ] || die "构建结束但未生成 ${dist_src}/index.html，请检查构建日志"
                log "前端构建完成：${dist_src}"
            elif [ "${have_dist}" -eq 1 ]; then
                # 升级场景：后端能单独更新，不该因为装不上 Node 就整体失败
                warn "Node.js 不可用，本次沿用旧前端产物（界面可能仍是旧版本）"
                warn "可本机执行 npm ci && npm run build，把 dist 上传到 ${INSTALL_DIR}/frontend/ 后重跑"
            else
                die "Node.js 不可用，无法构建前端。请手动安装 Node.js 18+ 后重试"
            fi
        elif [ "${have_dist}" -eq 1 ]; then
            warn "已跳过构建，本次沿用旧前端产物（界面可能仍是旧版本）"
        else
            die "已取消。请在本机 frontend 目录执行 npm ci && npm run build，把 dist 上传到 ${INSTALL_DIR}/frontend/ 后重跑本脚本"
        fi
    fi

    if same_dir "${SRC_DIR}" "${INSTALL_DIR}"; then
        log "源码目录即安装目录，前端产物已在 ${INSTALL_DIR}/frontend/dist"
        return 0
    fi

    # rm -rf 前再校验一次安装目录（realpath），并全程使用解析后的路径：
    # INSTALL_DIR 来自环境变量，误配成 / 或 $HOME 时会删掉系统/家目录。
    guard_install_dir
    log "复制前端构建产物到 ${RESOLVED_INSTALL_DIR}/frontend/dist ..."
    mkdir -p "${RESOLVED_INSTALL_DIR}/frontend"
    rm -rf "${RESOLVED_INSTALL_DIR}/frontend/dist"
    cp -a "${dist_src}" "${RESOLVED_INSTALL_DIR}/frontend/dist"
}

# ---------- 虚拟环境 ----------
setup_venv() {
    local vpy="${INSTALL_DIR}/venv/bin/python"
    if [ -x "${vpy}" ] && version_ok "${vpy}"; then
        log "复用已有虚拟环境：$("${vpy}" -V 2>&1)"
    else
        if [ -e "${INSTALL_DIR}/venv" ]; then
            warn "已有虚拟环境的 Python 版本不满足 3.10+，重建（旧环境会先停服务）"
            systemctl stop mini-siem >/dev/null 2>&1 || true
            rm -rf "${INSTALL_DIR}/venv"
        fi
        log "用 ${PYTHON} 创建虚拟环境（pip 源：${PYPI_MIRROR}）..."
        if ! "${PYTHON}" -m venv "${INSTALL_DIR}/venv" 2>/tmp/mini-siem-venv.err; then
            warn "创建虚拟环境失败：$(tail -n 3 /tmp/mini-siem-venv.err 2>/dev/null | tr '\n' ' ')"
            rm -f /tmp/mini-siem-venv.err
            if ask "是否尝试安装 venv 支持包（$(basename "${PYTHON}")-venv / python3-venv）后重试？"; then
                rm -rf "${INSTALL_DIR}/venv"
                pkg_install "$(basename "${PYTHON}")-venv" || pkg_install python3-venv || warn "venv 支持包安装失败"
                "${PYTHON}" -m venv "${INSTALL_DIR}/venv" || die "仍无法创建虚拟环境，请手动安装 venv 支持包后重试"
            else
                die "创建虚拟环境失败，请安装 venv 支持包（Debian/Ubuntu: python3-venv，RHEL: python3-libs）"
            fi
        fi
        vpy="${INSTALL_DIR}/venv/bin/python"
    fi

    if ! "${vpy}" -m pip --version >/dev/null 2>&1; then
        log "虚拟环境缺少 pip，尝试 ensurepip ..."
        "${vpy}" -m ensurepip --upgrade >/dev/null 2>&1 || true
    fi
    if ! "${vpy}" -m pip --version >/dev/null 2>&1; then
        log "使用 get-pip 引导安装 pip ..."
        curl -fsSL https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip.py \
            || die "下载 get-pip.py 失败（内网环境请手动准备 pip）"
        "${vpy}" /tmp/get-pip.py -i "${PYPI_MIRROR}" || die "pip 引导失败"
        rm -f /tmp/get-pip.py
    fi

    "${vpy}" -m pip install --upgrade pip -i "${PYPI_MIRROR}" -q \
        || warn "升级 pip 失败，继续使用现有版本"

    log "安装后端依赖 ..."
    if ! "${vpy}" -m pip install -r "${INSTALL_DIR}/backend/requirements.txt" -i "${PYPI_MIRROR}" -q; then
        warn "从 ${PYPI_MIRROR} 安装失败，改用官方 PyPI 重试 ..."
        "${vpy}" -m pip install -r "${INSTALL_DIR}/backend/requirements.txt" \
            || die "后端依赖安装失败，请检查网络或手动执行 pip install -r backend/requirements.txt"
    fi
    log "依赖安装完成（$("${vpy}" -V 2>&1)）"
}

# ---------- .env ----------
gen_token() {
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

# 向已存在的 .env 追加一段带标题的配置（升级时补齐新增项用）。
# 追加而不是重写：保留用户已改过的其它配置，且重跑脚本不会重复追加。
append_env_block() {
    local title="$1"
    local body="$2"
    {
        printf '\n# ---- %s（install.sh 升级时自动补充）----\n' "${title}"
        printf '%s\n' "${body}"
    } >> "${INSTALL_DIR}/.env"
}

write_env() {
    local token=""
    if [ -f "${INSTALL_DIR}/.env" ]; then
        log "已存在 ${INSTALL_DIR}/.env，保留原有配置"
        if grep -q '^AGENT_TOKEN=$' "${INSTALL_DIR}/.env" 2>/dev/null; then
            token="$(gen_token)"
            sed -i "s#^AGENT_TOKEN=.*#AGENT_TOKEN=${token}#" "${INSTALL_DIR}/.env"
            warn "检测到 AGENT_TOKEN 为空，已补写随机令牌"
        fi
        # 端口以 .env 为准：把本次实际使用的端口写回去（没有该行就追加），
        # systemd unit 里的 --port 也从这里同步，多次重跑才不会被改回 8000。
        if grep -q '^SERVICE_PORT=' "${INSTALL_DIR}/.env" 2>/dev/null; then
            sed -i "s#^SERVICE_PORT=.*#SERVICE_PORT=${SERVICE_PORT}#" "${INSTALL_DIR}/.env"
        else
            printf '\n# ---- 服务监听端口（install.sh 维护；重跑时未传 SERVICE_PORT 会沿用此值）----\nSERVICE_PORT=%s\n' \
                "${SERVICE_PORT}" >> "${INSTALL_DIR}/.env"
        fi
        log "已同步端口到 .env：SERVICE_PORT=${SERVICE_PORT}"

        # 老版本的 .env 没有 OPS_DB_PATH，而后端工作目录是 INSTALL_DIR/backend，
        # 相对路径会把 ops.db 落到 backend/data/ 下，与备份的 data/ 分开。
        # 这里统一补成绝对路径，保证升级后三类数据库仍在同一目录。
        if ! grep -q '^OPS_DB_PATH=' "${INSTALL_DIR}/.env" 2>/dev/null; then
            append_env_block "存储与运营数据" \
"# 资产/工单/漏洞/情报/合规/知识库/审计使用的独立库（升级时由 install.sh 补写）
OPS_DB_PATH=${INSTALL_DIR}/data/ops.db"
            log "已在 .env 中补写 OPS_DB_PATH=${INSTALL_DIR}/data/ops.db"
        fi
        # 同样补齐新增的可选配置项，避免老安装缺少说明、日后不知道有这个开关
        if ! grep -q '^ASSET_AUTO_DISCOVERY=' "${INSTALL_DIR}/.env" 2>/dev/null; then
            append_env_block "资产与风险量化" \
"# 资产自动发现总开关（后台可热切换；关闭后日志中的新主机名不再自动建资产）
ASSET_AUTO_DISCOVERY=true
# 风险分时间衰减半衰期（小时）
RISK_HALF_LIFE_HOURS=24
# 操作审计保留天数
AUDIT_RETENTION_DAYS=180"
            log "已在 .env 中补写资产与风险量化的默认配置"
        fi
        return
    fi

    token="${AGENT_TOKEN:-}"
    if [ -z "${token}" ]; then
        token="$(gen_token)"
    fi

    log "生成配置文件 ${INSTALL_DIR}/.env ..."
    local env_tmp
    env_tmp="$(mktemp)"
    cat > "${env_tmp}" <<EOF
# ===== Mini SIEM 低负载（SQLite 单进程）配置 =====

# ---- 服务监听端口（由 install.sh 写入；重跑脚本不传 SERVICE_PORT 时沿用此值）----
SERVICE_PORT=${SERVICE_PORT}

# ---- 存储后端：sqlite 零依赖；elasticsearch 需另装 ES ----
STORAGE_BACKEND=sqlite
SQLITE_PATH=${INSTALL_DIR}/data/siem.db
SYSTEM_DB_PATH=${INSTALL_DIR}/data/system.db
# 资产/工单/漏洞/情报/合规/知识库/审计使用的独立库。
# 必须写绝对路径：后端进程的工作目录是 ${INSTALL_DIR}/backend，
# 沿用相对路径 data/ops.db 会落到 backend/data/ 下，与备份脚本、.gitignore 的 data/ 不一致。
OPS_DB_PATH=${INSTALL_DIR}/data/ops.db
ES_RETENTION_DAYS=30

# ---- 规则目录 ----
RULES_DIR=${INSTALL_DIR}/rules
RULES_RELOAD_INTERVAL=60

# ---- 资产与风险量化 ----
# 资产自动发现总开关（后台可热切换）
ASSET_AUTO_DISCOVERY=true
# 风险分时间衰减半衰期（小时）；权重留空用内置默认值，后台可热改
RISK_HALF_LIFE_HOURS=24
# 操作审计保留天数
AUDIT_RETENTION_DAYS=180

# ---- 文件上传（EVTX 安全日志可能较大）----
MAX_UPLOAD_MB=200
MAX_UPLOAD_LINES=200000

# ---- 由后端托管前端静态文件（免装 nginx）----
FRONTEND_DIST=${INSTALL_DIR}/frontend/dist

# ---- 采集鉴权（务必修改）----
# 是否允许 Agent 自动采集上报；关闭后仅保留网页/API 手动上传（后台可热切换）
AGENT_INGEST_ENABLED=true
AGENT_TOKEN=${token}
# 第三方 API 静态令牌（可留空）；浏览器端请使用管理员账号登录
API_TOKEN=

# ---- 管理后台登录 ----
ADMIN_USERNAME=admin
# 初始密码：留空则由后端随机生成并在启动日志中打印一次（推荐）；
# 也可在此指定自己的初始密码，首次登录均会被强制要求修改
ADMIN_PASSWORD=
JWT_SECRET=
TOKEN_EXPIRE_HOURS=12

# ---- GeoIP（有 mmdb 就填绝对路径，留空则跳过离线解析）----
GEOIP_DB_PATH=
GEOIP_ONLINE_FALLBACK=true
# 离线库加载成功时是否跳过在线解析（开启可避免上传日志时逐个 IP 联网造成卡顿）
GEOIP_OFFLINE_ONLY=false
# 出站地址白名单（SSRF 防护）：在线 GeoIP 与通知 Webhook 默认拒绝内网/云元数据地址，
# 如需访问自建内网服务，把主机名填在这里（逗号分隔）
SIEM_GEOIP_ALLOWED_HOSTS=
SIEM_NOTIFY_ALLOWED_HOSTS=

# ---- 时间处理（必须与日志来源主机时区一致，否则时段规则会反向误判）----
LOCAL_TIMEZONE=Asia/Shanghai

# ---- 告警降噪 ----
ALERT_COOLDOWN=300
MIN_ALERT_SEVERITY=low
IP_WHITELIST=127.0.0.1,::1
IGNORE_INTERNAL_SRC=false

# ---- 其他 ----
LOG_LEVEL=INFO
# 后端自己托管前端（FRONTEND_DIST）时浏览器请求与 API 同源，CORS 实际用不到；
# 这里写具体来源而不是 *，避免任意网站跨域读取日志/告警。
# 若确实需要从其它地址跨域访问 API，改成实际地址，例如 http://192.168.1.10:${SERVICE_PORT}
CORS_ORIGINS=http://localhost:${SERVICE_PORT}
EOF
    install -m 600 "${env_tmp}" "${INSTALL_DIR}/.env"
    rm -f "${env_tmp}"
}

# ---------- 启动前自检 ----------
smoke_test() {
    log "自检：导入后端应用（这一步能提前发现 Python 版本/依赖问题）..."
    local out=""
    out="$( cd "${INSTALL_DIR}/backend" && "${INSTALL_DIR}/venv/bin/python" -c 'import app.main' 2>&1 )" && {
        log "后端导入正常"
        return 0
    }
    warn "后端导入失败，最近输出："
    printf '%s\n' "${out}" | tail -n 20 | sed 's/^/    /'
    die "后端无法启动（最常见原因是 Python 版本低于 3.10）。修复后重跑本脚本即可，已生成的数据不受影响"
}

# ---------- systemd ----------
install_service() {
    # 容器/WSL 里没有 systemd，先给出明确错误，避免复制到一半才失败
    ensure_systemd
    log "安装 systemd 服务 ..."
    sed -e "s#/opt/mini-siem#${INSTALL_DIR}#g" \
        "${SCRIPT_DIR}/mini-siem.service" > /etc/systemd/system/mini-siem.service
    # uvicorn 的端口只能通过命令行参数给，这里从 .env 的 SERVICE_PORT 同步过来
    sed -i "s#--port [0-9]\{1,\}#--port ${SERVICE_PORT}#" /etc/systemd/system/mini-siem.service

    chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
    systemctl daemon-reload
    systemctl enable mini-siem >/dev/null 2>&1
    systemctl restart mini-siem
}

wait_healthy() {
    log "等待服务就绪（http://127.0.0.1:${SERVICE_PORT}/api/v1/health，最多 60 秒）..."
    local i body=""
    local health_url="http://127.0.0.1:${SERVICE_PORT}/api/v1/health"
    for i in $(seq 1 60); do
        if command -v curl >/dev/null 2>&1; then
            if body="$(curl -fsS --max-time 3 "${health_url}" 2>/dev/null)"; then
                log "健康检查通过：${body}"
                return 0
            fi
        else
            # ensure_base_packages 正常会装上 curl；万一没有，用 venv 里的 python 兜底
            if "${INSTALL_DIR}/venv/bin/python" -c 'import sys,urllib.request; sys.exit(0 if urllib.request.urlopen(sys.argv[1], timeout=3).getcode() == 200 else 1)' "${health_url}" >/dev/null 2>&1; then
                log "健康检查通过（/api/v1/health 返回 200）"
                return 0
            fi
        fi
        sleep 1
    done
    warn "健康检查超时（60 秒内 /api/v1/health 未返回 200；服务可能仍在启动，或已启动失败）"
    return 1
}

# ---------- 主流程 ----------
main() {
    local arg=""
    for arg in "$@"; do
        case "${arg}" in
            -y|--yes) ASSUME_YES=1 ;;
            -h|--help) usage; exit 0 ;;
            *) die "未知参数：${arg}（可用：-y / -h）" ;;
        esac
    done

    require_root
    # 先做目录守卫：整条流程后面有 rm -rf / chown -R，必须在任何写操作前拦住误配
    guard_install_dir
    # 未显式指定端口时沿用已有 .env，保证重跑幂等
    load_env_port
    case "${SERVICE_PORT}" in
        *[!0-9]*) die "SERVICE_PORT=${SERVICE_PORT} 不是合法数字" ;;
    esac
    if [ "${SERVICE_PORT}" -lt 1024 ] || [ "${SERVICE_PORT}" -gt 65535 ]; then
        die "SERVICE_PORT=${SERVICE_PORT} 超出 1024-65535 范围"
    fi
    log "安装目录：${RESOLVED_INSTALL_DIR}"
    log "监听端口：${SERVICE_PORT}"
    log "源码目录：${SRC_DIR}"

    step "1/7 环境预检"
    detect_pkg
    ensure_base_packages
    ensure_python
    ensure_systemd
    ensure_port

    step "2/7 备份并准备程序文件"
    backup_before_upgrade
    ensure_user
    sync_backend

    step "3/7 准备前端（缺 dist 时现场构建）"
    prepare_frontend

    step "4/7 创建虚拟环境并安装依赖"
    setup_venv

    step "5/7 写入配置"
    write_env

    step "6/7 启动前自检"
    smoke_test

    step "7/7 安装并启动服务"
    install_service
    if ! wait_healthy; then
        # 服务已经装好、只是没起来：给出日志与可复制的排查命令，再以非 0 退出
        health_failure_report
        exit 1
    fi

    echo
    log "部署完成！"
    echo "  访问地址 ： http://<服务器IP>:${SERVICE_PORT}/"
    echo "  登录账号 ： admin（初始密码在服务启动日志中，仅打印一次）"
    echo "            查看命令：journalctl -u mini-siem -n 30 | grep 初始密码"
    echo "  采集令牌 ： 见 ${INSTALL_DIR}/.env 中的 AGENT_TOKEN"
    echo "  升级备份 ： ${INSTALL_DIR}/backups/（每次重跑自动备份 data 与 .env）"
    echo "  查看状态 ： systemctl status mini-siem"
    echo "  查看日志 ： journalctl -u mini-siem -f"
    echo "  修改配置 ： 编辑 ${INSTALL_DIR}/.env 后执行 systemctl restart mini-siem"
    echo "  忘记密码 ： cd ${INSTALL_DIR}/backend && ../venv/bin/python reset_admin.py"
    echo "  采集 Agent：需另外部署 agent/siem_agent.py（本脚本不安装），见 README「采集 Agent」一节"
    echo
    warn "如服务器有安全组/防火墙，请放行 TCP ${SERVICE_PORT} 端口"
}

# 允许被 source 做单元测试（不自动执行 main）
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
