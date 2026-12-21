#!/usr/bin/env bash
# ============================================================
# Mini SIEM 裸机部署脚本 v2（SQLite 单进程，低负载方案）
#
# 设计目标：
#   1. 自动检测环境：OS/包管理器/systemd/CPU/内存/磁盘/Python/Node/端口/已有安装，
#      先出一份体检报告，再决定做什么，不会一上来就改系统；
#   2. 一键安装：sudo bash deploy/install.sh install -y 即可完成全部流程；
#   3. 参数可配置：命令行参数 > 环境变量 > 已有 .env > 脚本默认值，
#      且安装后可用 `install.sh config` 继续改配置并平滑重启。
#
# 子命令：
#   install     安装或升级（默认动作，幂等，重跑安全）
#   check       只做环境体检并打印报告，不改动系统
#   config      修改已安装实例的配置并重启（端口/令牌/存储/时区/任意键值）
#   status      查看安装状态、服务状态与健康检查
#   uninstall   卸载（默认保留 data/ 与 .env；--purge 才删数据）
#   help        显示帮助
#
# 常用示例：
#   sudo bash deploy/install.sh check
#   sudo bash deploy/install.sh install -y
#   sudo bash deploy/install.sh install -y -p 8889 -d /srv/mini-siem
#   sudo bash deploy/install.sh install -y --storage elasticsearch --es-url http://127.0.0.1:9200
#   sudo bash deploy/install.sh config --set LOG_LEVEL=DEBUG --set ALERT_COOLDOWN=600
#   sudo bash deploy/install.sh config -p 9000
#   sudo bash deploy/install.sh status
#   sudo bash deploy/install.sh uninstall --purge
#
# 支持系统：Ubuntu / Debian（apt）、CentOS / RHEL / Rocky / Alma / Anolis / Alibaba Cloud Linux（dnf/yum）
# 依赖：bash 4+、systemd（容器/WSL 无 systemd 时请改用 docker compose）
# ============================================================
set -euo pipefail

# ============================================================
# 一、默认值（全部可被命令行参数或环境变量覆盖）
# ============================================================
INSTALL_DIR="${INSTALL_DIR:-/opt/mini-siem}"
SERVICE_PORT="${SERVICE_PORT:-}"
SERVICE_PORT_FROM_ENV="${SERVICE_PORT:-}"
PYPI_MIRROR="${PYPI_MIRROR:-https://pypi.tuna.tsinghua.edu.cn/simple}"
NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmmirror.com}"
NODE_VERSION="${NODE_VERSION:-20.19.0}"
PYTHON_BIN="${PYTHON_BIN:-}"

STORAGE_BACKEND="${STORAGE_BACKEND:-}"
ES_URL="${ES_URL:-}"
ES_RETENTION_DAYS="${ES_RETENTION_DAYS:-}"
LOCAL_TIMEZONE="${LOCAL_TIMEZONE:-}"
AGENT_TOKEN="${AGENT_TOKEN:-}"
ADMIN_USERNAME="${ADMIN_USERNAME:-}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"

MIN_PYTHON_MAJOR=3
MIN_PYTHON_MINOR=10
MIN_NODE_MAJOR=18
SERVICE_NAME="mini-siem"
SERVICE_USER="minisiem"
SWAP_FILE="/swapfile-mini-siem"

ASSUME_YES="${MINI_SIEM_YES:-}"
DRY_RUN=0
BUILD_FRONTEND_MODE="auto"     # auto | always | never
SKIP_DEPS=0
PURGE=0
COMMAND=""
ENV_OVERRIDES=()               # --set KEY=VALUE（可重复）
# 记录用户是否显式给过任何配置项：config 子命令据此判断「确实要改东西」
PARAMS_GIVEN=0

# 由环境检测填充
PKG=""                         # apt | dnf | yum | ""
PYTHON=""
ARCH=""
OS_NAME=""
OS_VERSION=""
OS_FAMILY=""
CPU_CORES=0
MEM_MB=0
SWAP_MB=0
DISK_AVAIL_GB=0
HAS_SYSTEMD=0
NODE_DESC="未安装"
PORT_STATE="未知"
EXISTING_INSTALL=0
EXISTING_VERSION=""
SERVICE_STATE="未安装"

# guard_install_dir 会把 INSTALL_DIR 覆盖成 realpath 解析后的绝对路径
RESOLVED_INSTALL_DIR="${INSTALL_DIR}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# ============================================================
# 二、输出与交互
# ============================================================
log()  { printf '\033[32m[mini-siem]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[mini-siem]\033[0m %s\n' "$*"; }
err()  { printf '\033[31m[mini-siem]\033[0m %s\n' "$*" >&2; }
step() { printf '\n\033[36m[mini-siem]\033[0m ===== %s =====\n' "$*"; }
die()  { err "错误：$*"; exit 1; }

# 键值对齐输出（用于环境报告）
kv() { printf '  %-12s %s\n' "$1" "$2"; }

# 把可能为空/非数字的取值归一成整数，避免 `[ "" -gt 0 ]` 在 set -e 下直接终止脚本
to_int() {
    case "${1:-}" in
        ''|*[!0-9]*) echo 0 ;;
        *)           echo "$1" ;;
    esac
}

# 交互确认：显式 -y、非 TTY、或 dry-run 时自动同意
ask() {
    local prompt="${1:-}" reply=""
    if [ -n "${ASSUME_YES}" ] || [ "${DRY_RUN}" = "1" ] || [ ! -t 0 ]; then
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

# dry-run 下只打印，不执行
run() {
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将执行：$*"
        return 0
    fi
    "$@"
}

usage() {
    cat <<'USAGE'
Mini SIEM 部署脚本 v2

用法: install.sh [命令] [选项]

命令（缺省为 install）:
  install                安装或升级（幂等，重跑安全）
  check                  只做环境体检并打印报告，不改动系统
  config                 修改已安装实例的配置并重启
  status                 查看安装状态、服务状态与健康检查
  uninstall              卸载服务与程序（默认保留 data/ 与 .env）
  help                   显示本帮助

选项（install / config 通用；命令行优先于环境变量）:
  -d, --dir DIR            安装目录（默认 /opt/mini-siem）
  -p, --port PORT          监听端口（默认沿用 .env，否则 8000）
      --agent-token TOK    采集令牌 AGENT_TOKEN（默认随机生成）
      --admin-username N   管理员账号（默认 admin）
      --admin-password P   管理员初始密码（默认留空=随机并在启动日志打印）
      --storage MODE       存储后端：sqlite（默认）| elasticsearch
      --es-url URL         Elasticsearch 地址（--storage elasticsearch 时必填）
      --retention-days N   日志保留天数（默认 30）
      --timezone TZ        本地时区（默认 Asia/Shanghai）
      --pypi URL           pip 源
      --npm URL            npm 源
      --node-version V     自动安装 Node.js 时使用的版本（默认 20.19.0）
      --python BIN         指定 Python 解释器（需 >= 3.10）
      --build-frontend     强制重建前端
      --no-build-frontend  不构建前端，沿用现有 dist
      --skip-deps          跳过系统依赖包的安装
      --set KEY=VALUE      直接写任意 .env 配置项（可重复）
  -y, --yes                全部提示自动确认（适合脚本化）
      --dry-run            只打印将要执行的动作，不做任何修改
  -h, --help               显示本帮助

示例:
  sudo bash deploy/install.sh check
  sudo bash deploy/install.sh install -y
  sudo bash deploy/install.sh install -y -p 8889 -d /srv/mini-siem
  sudo bash deploy/install.sh config -p 9000 --set LOG_LEVEL=DEBUG
  sudo bash deploy/install.sh status
  sudo bash deploy/install.sh uninstall            # 保留数据
  sudo bash deploy/install.sh uninstall --purge    # 连数据一起删

环境变量等价写法（不传参数时生效）:
  INSTALL_DIR  SERVICE_PORT  AGENT_TOKEN  PYPI_MIRROR  NPM_REGISTRY
  NODE_VERSION  PYTHON_BIN  STORAGE_BACKEND  ES_URL  ES_RETENTION_DAYS
  LOCAL_TIMEZONE  ADMIN_USERNAME  ADMIN_PASSWORD  MINI_SIEM_YES=1
USAGE
}

# ============================================================
# 三、参数解析
# ============================================================
need_value() {
    # $1=参数名 $2=已消费偏移后的值（可能为空）
    [ -n "${2:-}" ] || die "参数 $1 需要一个值（例如 $1 8889）"
}

parse_args() {
    local arg="" val=""
    while [ $# -gt 0 ]; do
        arg="$1"
        case "${arg}" in
            install|check|config|status|uninstall|help) COMMAND="${arg}"; shift ;;
            -d|--dir)          shift; need_value "--dir" "${1:-}"; INSTALL_DIR="$1"; PARAMS_GIVEN=1; shift ;;
            # 端口显式指定时必须同时写入 SERVICE_PORT_FROM_ENV，
            # 否则 detect_environment → load_env_port 会用 .env 里的旧端口覆盖它。
            -p|--port)         shift; need_value "--port" "${1:-}"; SERVICE_PORT="$1"; SERVICE_PORT_FROM_ENV="$1"; PARAMS_GIVEN=1; shift ;;
            --agent-token)     shift; need_value "--agent-token" "${1:-}"; AGENT_TOKEN="$1"; PARAMS_GIVEN=1; shift ;;
            --admin-username)  shift; need_value "--admin-username" "${1:-}"; ADMIN_USERNAME="$1"; PARAMS_GIVEN=1; shift ;;
            --admin-password)  shift; need_value "--admin-password" "${1:-}"; ADMIN_PASSWORD="$1"; PARAMS_GIVEN=1; shift ;;
            --storage)         shift; need_value "--storage" "${1:-}"; STORAGE_BACKEND="$1"; PARAMS_GIVEN=1; shift ;;
            --es-url)          shift; need_value "--es-url" "${1:-}"; ES_URL="$1"; PARAMS_GIVEN=1; shift ;;
            --retention-days)  shift; need_value "--retention-days" "${1:-}"; ES_RETENTION_DAYS="$1"; PARAMS_GIVEN=1; shift ;;
            --timezone)        shift; need_value "--timezone" "${1:-}"; LOCAL_TIMEZONE="$1"; PARAMS_GIVEN=1; shift ;;
            --pypi)            shift; need_value "--pypi" "${1:-}"; PYPI_MIRROR="$1"; PARAMS_GIVEN=1; shift ;;
            --npm)             shift; need_value "--npm" "${1:-}"; NPM_REGISTRY="$1"; PARAMS_GIVEN=1; shift ;;
            --node-version)    shift; need_value "--node-version" "${1:-}"; NODE_VERSION="$1"; PARAMS_GIVEN=1; shift ;;
            --python)          shift; need_value "--python" "${1:-}"; PYTHON_BIN="$1"; PARAMS_GIVEN=1; shift ;;
            --build-frontend)    BUILD_FRONTEND_MODE="always"; shift ;;
            --no-build-frontend) BUILD_FRONTEND_MODE="never"; shift ;;
            --skip-deps)       SKIP_DEPS=1; shift ;;
            --set)             shift; need_value "--set" "${1:-}"; ENV_OVERRIDES+=("$1"); PARAMS_GIVEN=1; shift ;;
            -y|--yes)          ASSUME_YES=1; shift ;;
            --dry-run)         DRY_RUN=1; shift ;;
            --purge)           PURGE=1; shift ;;
            -h|--help)         COMMAND="help"; shift ;;
            *) die "未知参数：${arg}（用 --help 查看可用参数）" ;;
        esac
    done
    COMMAND="${COMMAND:-install}"
}

# ============================================================
# 四、安全守卫（后续有 rm -rf / chown -R，必须先过这一关）
# ============================================================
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
    local raw="${INSTALL_DIR}" real="" home="${HOME:-}" home_real=""
    [ -n "${raw}" ] || die "安装目录为空，拒绝继续（后续会删除/覆盖该目录）"
    [ "${#raw}" -ge 5 ] || die "安装目录 ${raw} 长度小于 5，疑似误配，已中止"
    [ "${raw}" != "/" ] || die "安装目录不能是根目录 /，已中止"
    if ! real="$(resolve_real_path "${raw}")" || [ -z "${real}" ]; then
        die "无法解析安装目录 ${raw} 的真实路径，已中止"
    fi
    [ "${real}" != "/" ] || die "安装目录解析后是根目录 /，已中止"
    if [ -n "${home}" ]; then
        home_real="$(resolve_real_path "${home}" || echo "${home}")"
        [ "${real}" != "${home_real}" ] || die "安装目录不能是当前用户 HOME（${home}），已中止"
    fi
    case "${real}" in
        /bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/usr|/var)
            die "安装目录 ${real} 是系统目录，拒绝执行安装/删除操作" ;;
    esac
    RESOLVED_INSTALL_DIR="${real}"
    [ "${real}" = "${raw}" ] || log "安装目录真实路径：${real}"
}

require_root() {
    [ "$(id -u)" -eq 0 ] || die "请使用 root 或 sudo 运行本脚本"
}

# ============================================================
# 五、环境检测
# ============================================================
detect_os() {
    ARCH="$(uname -m 2>/dev/null || echo unknown)"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_NAME="${NAME:-unknown}"
        OS_VERSION="${VERSION_ID:-}"
        case "${ID:-}" in
            ubuntu|debian|linuxmint|raspbian) OS_FAMILY="debian" ;;
            centos|rhel|rocky|almalinux|almalinux*|anolis|fedora|openeuler) OS_FAMILY="rhel" ;;
            *) OS_FAMILY="unknown" ;;
        esac
    else
        OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
        OS_VERSION=""
        OS_FAMILY="unknown"
    fi
}

detect_pkg() {
    if command -v apt-get >/dev/null 2>&1; then
        PKG="apt"
    elif command -v dnf >/dev/null 2>&1; then
        PKG="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG="yum"
    else
        PKG=""
    fi
}

detect_systemd() {
    HAS_SYSTEMD=0
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        HAS_SYSTEMD=1
    fi
}

detect_resources() {
    CPU_CORES="$(to_int "$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 0)")"
    MEM_MB=0
    SWAP_MB=0
    if [ -r /proc/meminfo ]; then
        MEM_MB="$(to_int "$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)")"
        SWAP_MB="$(to_int "$(awk '/^SwapTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)")"
    fi
    DISK_AVAIL_GB=0
    local probe="${INSTALL_DIR}"
    [ -d "${probe}" ] || probe="$(dirname "${probe}")"
    while [ ! -d "${probe}" ] && [ "${probe}" != "/" ]; do
        probe="$(dirname "${probe}")"
    done
    if command -v df >/dev/null 2>&1; then
        DISK_AVAIL_GB="$(to_int "$(df -Pk "${probe}" 2>/dev/null | awk 'NR==2{printf "%d", $4/1024/1024}' || echo 0)")"
    fi
}

detect_existing_install() {
    EXISTING_INSTALL=0
    EXISTING_VERSION=""
    if [ -e "${INSTALL_DIR}/.env" ] || [ -d "${INSTALL_DIR}/data" ]; then
        EXISTING_INSTALL=1
        # 语义版本唯一来源：backend/app/__init__.py 里的 __version__
        local ver_file="${INSTALL_DIR}/backend/app/__init__.py"
        if [ -f "${ver_file}" ]; then
            # 用 awk 以双引号为分隔符取第 2 段：避免在 sed 里写引号转义（可读性差且易错）
            EXISTING_VERSION="$(awk -F'"' '/^__version__/{print $2; exit}' "${ver_file}" 2>/dev/null)"
        fi
        [ -n "${EXISTING_VERSION}" ] || EXISTING_VERSION="未知"
    fi
    SERVICE_STATE="未安装"
    if [ "${HAS_SYSTEMD}" = "1" ] && systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
        if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
            SERVICE_STATE="运行中（active）"
        else
            SERVICE_STATE="已安装未运行（inactive/failed）"
        fi
    fi
}

detect_node() {
    NODE_DESC="未安装"
    if command -v node >/dev/null 2>&1; then
        local v=""
        v="$(node -v 2>/dev/null || echo "")"
        if command -v npm >/dev/null 2>&1; then
            NODE_DESC="${v} / npm $(npm -v 2>/dev/null || echo '?')"
        else
            NODE_DESC="${v}（缺 npm）"
        fi
    fi
}

port_busy() {
    local port="$1" out=""
    if command -v ss >/dev/null 2>&1; then
        out="$(ss -ltnH "sport = :${port}" 2>/dev/null | head -n 1)"
    elif command -v netstat >/dev/null 2>&1; then
        out="$(netstat -ltn 2>/dev/null | awk -v p=":${port}" '$4 ~ p"$" {print; exit}')"
    fi
    [ -n "${out}" ]
}

# 端口是否被「当前的 mini-siem 服务」占用（服务 active 不等于它占着这个端口）
port_owned_by_mini_siem() {
    local port="$1" pid="" main_pid=""
    command -v ss >/dev/null 2>&1 || return 1
    pid="$(ss -ltnpH "sport = :${port}" 2>/dev/null | sed -n 's/.*pid=\([0-9]\{1,\}\).*/\1/p' | head -n 1)"
    [ -n "${pid}" ] || return 1
    if command -v systemctl >/dev/null 2>&1; then
        main_pid="$(systemctl show -p MainPID --value "${SERVICE_NAME}" 2>/dev/null || true)"
        if [ -n "${main_pid}" ] && [ "${main_pid}" != "0" ] && [ "${pid}" = "${main_pid}" ]; then
            return 0
        fi
    fi
    ps -p "${pid}" -o args= 2>/dev/null | grep -q 'uvicorn.*app\.main' && return 0
    return 1
}

detect_port_state() {
    PORT_STATE="未知（缺少 ss/netstat）"
    if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
        return 0
    fi
    if port_busy "${SERVICE_PORT}"; then
        if port_owned_by_mini_siem "${SERVICE_PORT}"; then
            PORT_STATE="由本服务占用（重启后继续使用）"
        else
            PORT_STATE="被其它进程占用（冲突，需换端口）"
        fi
    else
        PORT_STATE="空闲"
    fi
}

# 重跑且未显式指定端口时，沿用已有 .env 中的端口，保证幂等
load_env_port() {
    if [ -n "${SERVICE_PORT_FROM_ENV}" ]; then
        return 0
    fi
    [ -f "${INSTALL_DIR}/.env" ] || return 0
    local existing=""
    existing="$(sed -n 's/^SERVICE_PORT=\([0-9]\{1,\}\).*/\1/p' "${INSTALL_DIR}/.env" 2>/dev/null | tail -n 1)"
    [ -n "${existing}" ] || return 0
    if [ "${existing}" -ge 1 ] 2>/dev/null && [ "${existing}" -le 65535 ] 2>/dev/null; then
        SERVICE_PORT="${existing}"
    fi
}

validate_port() {
    [ -n "${SERVICE_PORT}" ] || SERVICE_PORT=8000
    case "${SERVICE_PORT}" in
        *[!0-9]*) die "端口 ${SERVICE_PORT} 不是合法数字" ;;
    esac
    if [ "${SERVICE_PORT}" -lt 1024 ] || [ "${SERVICE_PORT}" -gt 65535 ]; then
        die "端口 ${SERVICE_PORT} 超出 1024-65535 范围"
    fi
}

# 环境检测总入口：只读，不修改系统
detect_environment() {
    detect_os
    detect_pkg
    detect_systemd
    detect_resources
    load_env_port
    [ -n "${SERVICE_PORT}" ] || SERVICE_PORT=8000
    validate_port
    detect_existing_install
    detect_node
    detect_port_state
}

print_env_report() {
    step "环境体检报告"
    kv "操作系统" "${OS_NAME} ${OS_VERSION}（${ARCH}）"
    kv "包管理器" "${PKG:-未识别（缺失依赖需手动安装）}"
    if [ "${HAS_SYSTEMD}" = "1" ]; then
        kv "systemd" "可用"
    else
        kv "systemd" "不可用 —— 容器/WSL 请改用 docker compose 部署"
    fi
    kv "CPU / 内存" "${CPU_CORES} 核 / ${MEM_MB} MB（swap ${SWAP_MB} MB）"
    kv "磁盘可用" "${DISK_AVAIL_GB} GB（目标目录所在分区）"
    kv "Python" "$(python_desc_for_report)"
    kv "Node.js" "${NODE_DESC}"
    kv "监听端口" "${SERVICE_PORT} → ${PORT_STATE}"
    if [ "${EXISTING_INSTALL}" = "1" ]; then
        kv "已有安装" "是（${INSTALL_DIR}，版本 ${EXISTING_VERSION}，服务 ${SERVICE_STATE}）→ 本次为升级"
    else
        kv "已有安装" "否 → 本次为全新安装"
    fi

    # 资源建议（只提示，不阻断）
    if [ "${MEM_MB}" -gt 0 ] && [ "${MEM_MB}" -lt 512 ] && [ "${SWAP_MB}" -lt 512 ]; then
        warn "内存仅 ${MEM_MB}MB 且无 swap：SQLite 模式可运行，但上传大日志文件时可能吃紧，建议加 swap"
    fi
    if [ "${DISK_AVAIL_GB}" -gt 0 ] && [ "${DISK_AVAIL_GB}" -lt 5 ]; then
        warn "目标分区可用空间仅 ${DISK_AVAIL_GB}GB，日志增长很快，建议先清理或换目录"
    fi
}

python_desc_for_report() {
    local found=""
    if found="$(find_python 2>/dev/null)"; then
        echo "${found} = $("${found}" -V 2>&1)"
    else
        echo "未找到 >= ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}（安装时会尝试自动安装）"
    fi
}

# ============================================================
# 六、包管理与 Python
# ============================================================
pkg_install() {
    [ -n "${PKG}" ] || return 1
    [ "${SKIP_DEPS}" = "1" ] && { warn "已指定 --skip-deps，跳过安装：$*"; return 0; }
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将安装系统包：$*"
        return 0
    fi
    case "${PKG}" in
        apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" ;;
        dnf) dnf install -y -q "$@" ;;
        yum) yum install -y -q "$@" ;;
        *)   return 1 ;;
    esac
}

version_ok() {
    "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

current_python_desc() {
    local c="" found=""
    for c in python3 python3.9 python3.8 python3.7 python3.6; do
        if command -v "${c}" >/dev/null 2>&1; then
            found="${found}  ${c} = $("${c}" -V 2>&1)"
        fi
    done
    echo "${found:-  （未检测到任何 python3）}"
}

find_python() {
    local candidate=""
    if [ -n "${PYTHON_BIN}" ]; then
        if version_ok "${PYTHON_BIN}"; then
            echo "${PYTHON_BIN}"
            return 0
        fi
        warn "PYTHON_BIN=${PYTHON_BIN} 版本低于 ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}，已忽略"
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
    [ -n "${PKG}" ] || return 1
    local p=""
    for p in python3.11 python3.12 python3.10; do
        log "尝试用 ${PKG} 安装 ${p} ..."
        case "${PKG}" in
            apt) pkg_install "${p}" "${p}-venv" || pkg_install "${p}" || true ;;
            *)   pkg_install "${p}" || true ;;
        esac
        if command -v "${p}" >/dev/null 2>&1; then
            log "已安装 ${p}：$("${p}" -V 2>&1)"
            return 0
        fi
    done
    return 1
}

build_python_from_source() {
    local ver="3.11.9" tmp="" base="" url=""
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
    warn "本项目使用 list[str] / str | None 等新语法，3.8/3.9 装得上但启动即崩。"
    warn "当前系统里的 Python："
    current_python_desc | sed 's/^/    /'
    ask "是否现在安装 Python ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}+（推荐 3.11）？" \
        || die "请先安装 Python 3.10+ 后重试，或用 --python /path/to/python3.11 指定解释器"
    if install_python_pkgs && found="$(find_python)"; then
        PYTHON="${found}"
        log "Python 就绪：$("${PYTHON}" -V 2>&1)"
        return 0
    fi
    if [ "${PKG}" = "apt" ] && ask "系统仓库没有可用的 Python 3.11，是否添加 deadsnakes PPA 安装？"; then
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
    ask "是否从源码编译安装 Python 3.11（耗时较长，需 gcc 与 make）？" \
        || die "请手动安装 Python 3.10+ 后重试（CentOS 7 等老系统建议升级到 Rocky/Alma 9 或 Ubuntu 22.04）"
    build_python_from_source && found="$(find_python)" \
        || die "Python 源码编译失败，请手动安装 3.10+ 后重试"
    PYTHON="${found}"
    log "Python 就绪：$("${PYTHON}" -V 2>&1)"
}

# ============================================================
# 七、基础命令与系统检查
# ============================================================
ensure_base_packages() {
    [ "${SKIP_DEPS}" = "1" ] && { warn "已指定 --skip-deps，跳过基础命令检查"; return 0; }
    local missing="" c=""
    for c in curl tar gzip; do
        command -v "${c}" >/dev/null 2>&1 || missing="${missing} ${c}"
    done
    [ -z "${missing}" ] && return 0
    warn "缺少基础命令：${missing# }"
    ask "是否现在安装？" || die "缺少 ${missing# }，请手动安装后重试"
    if [ "${PKG}" = "apt" ] && [ "${DRY_RUN}" != "1" ]; then
        log "更新 apt 索引 ..."
        DEBIAN_FRONTEND=noninteractive apt-get update -y -q >/dev/null 2>&1 || warn "apt-get update 失败，继续尝试"
    fi
    # shellcheck disable=SC2086
    pkg_install ${missing} || die "安装 ${missing# } 失败，请手动安装后重试"
}

ensure_systemd() {
    if [ "${HAS_SYSTEMD}" != "1" ]; then
        if ! command -v systemctl >/dev/null 2>&1; then
            die "未找到 systemctl：当前环境没有 systemd，无法安装 ${SERVICE_NAME}.service。容器内请改用 docker compose 部署（见 README）"
        fi
        die "/run/systemd/system 不存在：systemd 未作为 init 运行（常见于容器/WSL），无法安装系统服务。请改用 docker compose 部署"
    fi
}

ensure_user() {
    if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
        log "创建系统用户 ${SERVICE_USER} ..."
        run useradd --system --shell /sbin/nologin --home-dir "${INSTALL_DIR}" "${SERVICE_USER}" 2>/dev/null \
            || run useradd --system --shell /usr/sbin/nologin --home-dir "${INSTALL_DIR}" "${SERVICE_USER}"
    fi
}

ensure_port() {
    local new_port=""
    while port_busy "${SERVICE_PORT}"; do
        if port_owned_by_mini_siem "${SERVICE_PORT}"; then
            log "端口 ${SERVICE_PORT} 由当前 ${SERVICE_NAME} 服务占用（本次会重启它），继续"
            return 0
        fi
        warn "端口 ${SERVICE_PORT} 已被其它进程占用："
        ss -ltnp "sport = :${SERVICE_PORT}" 2>/dev/null | sed 's/^/    /' || true
        if [ -n "${ASSUME_YES}" ] || [ ! -t 0 ]; then
            die "端口 ${SERVICE_PORT} 被占用。请用 --port <其它端口> 重新运行，或先释放该端口"
        fi
        ask "是否换一个端口？" || die "请先释放端口 ${SERVICE_PORT}，或用 --port <其它端口> 重新运行"
        printf '  ? 请输入新端口（1024-65535）: '
        read -r new_port || new_port=""
        [ -n "${new_port}" ] || die "未提供端口，部署中止"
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

# ============================================================
# 八、备份
# ============================================================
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
    [ -d "${INSTALL_DIR}/data" ] && items+=("data")
    [ -f "${INSTALL_DIR}/.env" ] && items+=(".env")
    # set -u 下空数组展开在 bash < 4.4 会报 unbound，这里显式兜底
    [ "${#items[@]}" -gt 0 ] || return 0
    log "升级前备份：${backup_file}（含 ${items[*]}）..."
    if ! tar -czf "${backup_file}" -C "${INSTALL_DIR}" "${items[@]}"; then
        rm -f "${backup_file}"
        die "升级前备份失败，已中止（不会覆盖现有 data/ 与 .env）。请检查磁盘空间与权限后重试"
    fi
    chmod 600 "${backup_file}" 2>/dev/null || true
    log "备份完成（回滚：tar -xzf ${backup_file} -C ${INSTALL_DIR}）"
}

# ============================================================
# 九、程序文件同步
# ============================================================
same_dir() {
    [ "$(cd "$1" 2>/dev/null && pwd -P)" = "$(cd "$2" 2>/dev/null && pwd -P)" ]
}

sync_backend() {
    run mkdir -p "${INSTALL_DIR}/backend" "${INSTALL_DIR}/rules" "${INSTALL_DIR}/data" \
        "${INSTALL_DIR}/frontend" "${INSTALL_DIR}/geoip"
    if same_dir "${SRC_DIR}" "${INSTALL_DIR}"; then
        # 源码目录即安装目录：不能 cp 到自身，但仍要把内置规则同步到 RULES_DIR
        log "源码目录即安装目录（${INSTALL_DIR}），同步内置规则到 ${INSTALL_DIR}/rules ..."
        run cp -a "${SRC_DIR}/backend/rules/." "${INSTALL_DIR}/rules/"
        return 0
    fi
    log "复制后端代码与规则到 ${INSTALL_DIR} ..."
    run cp -a "${SRC_DIR}/backend/app" "${INSTALL_DIR}/backend/"
    run cp -a "${SRC_DIR}/backend/requirements.txt" "${INSTALL_DIR}/backend/"
    run cp -a "${SRC_DIR}/backend/reset_admin.py" "${INSTALL_DIR}/backend/"
    run cp -a "${SRC_DIR}/backend/rules/." "${INSTALL_DIR}/rules/"
}

# ============================================================
# 十、Node.js 与前端构建
# ============================================================
node_major() {
    node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0
}

install_node_tarball() {
    local arch="" ver="" tmp="" base="" url=""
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
        if [ "${major:-0}" -ge "${MIN_NODE_MAJOR}" ] 2>/dev/null; then
            log "Node.js $(node -v)（npm $(npm -v)）可用"
            return 0
        fi
        warn "Node.js $(node -v) 版本过低，vite 5 需要 >= ${MIN_NODE_MAJOR}"
    else
        warn "未检测到 Node.js / npm，无法在服务器上构建前端"
    fi
    ask "是否下载 Node.js ${NODE_VERSION} 官方二进制包安装到 /usr/local（免编译）？" || return 1
    if ! install_node_tarball; then
        if [ -n "${PKG}" ] && ask "二进制包下载失败，是否改用系统包管理器安装 nodejs？"; then
            pkg_install nodejs || warn "nodejs 安装失败"
        fi
    fi
    command -v node >/dev/null 2>&1 && [ "$(node_major)" -ge "${MIN_NODE_MAJOR}" ] 2>/dev/null
}

ensure_build_memory() {
    local mem_mb=0 swap_mb=0 total=0
    if [ "${MEM_MB}" -gt 0 ]; then
        mem_mb="${MEM_MB}"
        swap_mb="${SWAP_MB}"
    elif [ -r /proc/meminfo ]; then
        mem_mb="$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo)"
        swap_mb="$(awk '/^SwapTotal:/{printf "%d", $2/1024}' /proc/meminfo)"
    else
        return 0
    fi
    total=$((mem_mb + swap_mb))
    [ "${total}" -ge 1800 ] && return 0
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
        log "swap 已启用（${SWAP_FILE}；卸载：swapoff ${SWAP_FILE} && rm -f ${SWAP_FILE}，并删除 /etc/fstab 对应行）"
    else
        warn "swapon 失败（容器环境常见），继续尝试构建"
    fi
}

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

# dist/ 在 .gitignore 里，git pull 不会更新它；只看「dist 是否存在」会把旧界面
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

    if [ "${BUILD_FRONTEND_MODE}" = "always" ]; then
        warn "已指定 --build-frontend，强制重建前端"
        have_dist=0
    fi

    if [ "${have_dist}" -eq 1 ] && [ "${BUILD_FRONTEND_MODE}" != "always" ] && ! frontend_is_stale; then
        log "已找到前端构建产物且不旧于源码：${dist_src}"
    elif [ "${BUILD_FRONTEND_MODE}" = "never" ] && [ "${have_dist}" -eq 1 ]; then
        warn "已指定 --no-build-frontend，沿用现有前端产物（界面可能不是最新）"
    else
        if [ "${have_dist}" -eq 1 ]; then
            warn "前端产物比源码旧（dist/ 不在版本库，git pull 不会更新它），需要重新构建"
        else
            warn "未找到 ${dist_src}/index.html"
            warn "仓库不包含构建产物（dist/ 在 .gitignore 中），需要在服务器上现构建，或本机构建后上传。"
        fi
        if [ "${BUILD_FRONTEND_MODE}" = "never" ]; then
            die "指定了 --no-build-frontend 但没有可用的 dist，请先构建或去掉该参数"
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
                warn "Node.js 不可用，本次沿用旧前端产物（界面可能仍是旧版本）"
                warn "可本机执行 npm ci && npm run build，把 dist 上传到 ${INSTALL_DIR}/frontend/ 后重跑"
            else
                die "Node.js 不可用，无法构建前端。请手动安装 Node.js ${MIN_NODE_MAJOR}+ 后重试"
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

    # rm -rf 前再校验一次（realpath），并全程使用解析后的路径
    guard_install_dir
    log "复制前端构建产物到 ${RESOLVED_INSTALL_DIR}/frontend/dist ..."
    run mkdir -p "${RESOLVED_INSTALL_DIR}/frontend"
    run rm -rf "${RESOLVED_INSTALL_DIR}/frontend/dist"
    run cp -a "${dist_src}" "${RESOLVED_INSTALL_DIR}/frontend/dist"
}

# ============================================================
# 十一、虚拟环境
# ============================================================
setup_venv() {
    local vpy="${INSTALL_DIR}/venv/bin/python"
    if [ -x "${vpy}" ] && version_ok "${vpy}"; then
        log "复用已有虚拟环境：$("${vpy}" -V 2>&1)"
    else
        if [ -e "${INSTALL_DIR}/venv" ]; then
            warn "已有虚拟环境的 Python 版本不满足 ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}+，重建（旧环境会先停服务）"
            run systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
            run rm -rf "${INSTALL_DIR}/venv"
        fi
        log "用 ${PYTHON} 创建虚拟环境（pip 源：${PYPI_MIRROR}）..."
        if [ "${DRY_RUN}" = "1" ]; then
            log "[dry-run] 将创建虚拟环境：${INSTALL_DIR}/venv"
            return 0
        fi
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

    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将安装后端依赖：pip install -r backend/requirements.txt -i ${PYPI_MIRROR}"
        return 0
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

# ============================================================
# 十二、.env 管理（install 与 config 共用）
# ============================================================
gen_token() {
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

# 幂等写入 .env 的单个键：存在则替换该行，不存在则追加
env_set() {
    local key="$1" value="$2" file="${INSTALL_DIR}/.env" escaped=""
    # dry-run 判断必须在文件存在性判断之前：全新安装时 .env 尚未生成，
    # 提前 return 会让 --set 的变更在 dry-run 报告里丢失。
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将写入 ${file}：${key}=${value}"
        return 0
    fi
    [ -f "${file}" ] || return 0
    if grep -q "^${key}=" "${file}" 2>/dev/null; then
        # 用 | 作分隔符，并转义 & \ | 三个 sed 特殊字符，避免值里有斜杠/路径时出错
        escaped="$(printf '%s' "${value}" | sed -e 's/[\\&|]/\\&/g')"
        sed -i "s|^${key}=.*|${key}=${escaped}|" "${file}"
    else
        printf '%s=%s\n' "${key}" "${value}" >> "${file}"
    fi
}

env_get() {
    local key="$1" file="${INSTALL_DIR}/.env"
    [ -f "${file}" ] || return 0
    sed -n "s/^${key}=\(.*\)/\1/p" "${file}" 2>/dev/null | tail -n 1
}

# 把新旧值差异打印出来，便于用户确认 config 改了什么
env_report_change() {
    local key="$1" before="$2" after="$3"
    if [ "${before}" = "${after}" ]; then
        kv "${key}" "${after}（未变）"
    else
        kv "${key}" "${before:-<空>} → ${after}"
    fi
}

# 全新安装时按模板生成 .env。
# 模板里的 ${...} 需要展开，因此用非引号 heredoc；这也要求正文与 EOF 顶格书写，
# 故单独成函数，避免把 write_env 的缩进搅乱。
create_env_file() {
    local storage="$1" es_url="$2" retention="$3" tz="$4" \
          admin_user="$5" token="$6" admin_pw="$7" env_tmp=""
    env_tmp="$(mktemp)"
    cat > "${env_tmp}" <<EOF
# ===== Mini SIEM 低负载（SQLite 单进程）配置 =====
# 本文件由 deploy/install.sh 生成。
# 改配置推荐：install.sh config --set KEY=VALUE（写回本文件并自动重启）

# ---- 服务监听端口（重跑 install 不传 --port 时沿用此值）----
SERVICE_PORT=${SERVICE_PORT}

# ---- 存储后端：sqlite 零依赖；elasticsearch 需另装 ES ----
STORAGE_BACKEND=${storage}
SQLITE_PATH=${INSTALL_DIR}/data/siem.db
SYSTEM_DB_PATH=${INSTALL_DIR}/data/system.db
# 资产/工单/漏洞/情报/合规/知识库/审计使用的独立库。
# 必须写绝对路径：后端进程工作目录是 ${INSTALL_DIR}/backend，
# 相对路径 data/ops.db 会落到 backend/data/ 下，与备份与 .gitignore 不一致。
OPS_DB_PATH=${INSTALL_DIR}/data/ops.db
ES_URL=${es_url}
ES_RETENTION_DAYS=${retention}

# ---- 规则目录 ----
RULES_DIR=${INSTALL_DIR}/rules
RULES_RELOAD_INTERVAL=60

# ---- 资产与风险量化 ----
ASSET_AUTO_DISCOVERY=true
RISK_HALF_LIFE_HOURS=24
AUDIT_RETENTION_DAYS=180

# ---- 文件上传（EVTX 安全日志可能较大）----
MAX_UPLOAD_MB=200
MAX_UPLOAD_LINES=200000

# ---- 由后端托管前端静态文件（免装 nginx）----
FRONTEND_DIST=${INSTALL_DIR}/frontend/dist

# ---- 采集鉴权（务必修改）----
AGENT_INGEST_ENABLED=true
AGENT_TOKEN=${token}
# 第三方 API 静态令牌（可留空）；浏览器端请使用管理员账号登录
API_TOKEN=

# ---- 管理后台登录 ----
ADMIN_USERNAME=${admin_user}
# 初始密码：留空则后端随机生成并在启动日志打印一次（推荐）；首次登录均强制改密
ADMIN_PASSWORD=${admin_pw}
JWT_SECRET=
TOKEN_EXPIRE_HOURS=12

# ---- GeoIP（有 mmdb 就填绝对路径，留空则跳过离线解析）----
GEOIP_DB_PATH=
GEOIP_ONLINE_FALLBACK=true
GEOIP_OFFLINE_ONLY=false
# 出站地址白名单（SSRF 防护）：在线 GeoIP 与通知 Webhook 默认拒绝内网/云元数据地址
SIEM_GEOIP_ALLOWED_HOSTS=
SIEM_NOTIFY_ALLOWED_HOSTS=

# ---- 时间处理（必须与日志来源主机时区一致，否则时段规则会反向误判）----
LOCAL_TIMEZONE=${tz}

# ---- 告警降噪 ----
ALERT_COOLDOWN=300
MIN_ALERT_SEVERITY=low
IP_WHITELIST=127.0.0.1,::1
IGNORE_INTERNAL_SRC=false

# ---- 其他 ----
LOG_LEVEL=INFO
# 后端自己托管前端时浏览器请求与 API 同源，CORS 实际用不到；
# 这里写具体来源而不是 *，避免任意网站跨域读取日志/告警。
CORS_ORIGINS=http://localhost:${SERVICE_PORT}
EOF
    install -m 600 "${env_tmp}" "${INSTALL_DIR}/.env"
    rm -f "${env_tmp}"
}

write_env() {
    local storage="" es_url="" retention="" tz="" admin_user=""

    # 参数未指定时，优先沿用已有 .env 里的值（保证 config / 重跑不覆盖用户设置）
    storage="${STORAGE_BACKEND:-$(env_get STORAGE_BACKEND)}"
    storage="${storage:-sqlite}"
    es_url="${ES_URL:-$(env_get ES_URL)}"
    retention="${ES_RETENTION_DAYS:-$(env_get ES_RETENTION_DAYS)}"
    retention="${retention:-30}"
    tz="${LOCAL_TIMEZONE:-$(env_get LOCAL_TIMEZONE)}"
    tz="${tz:-Asia/Shanghai}"
    admin_user="${ADMIN_USERNAME:-$(env_get ADMIN_USERNAME)}"
    admin_user="${admin_user:-admin}"

    case "${storage}" in
        sqlite|elasticsearch) ;;
        *) die "--storage 只能是 sqlite 或 elasticsearch，收到：${storage}" ;;
    esac
    if [ "${storage}" = "elasticsearch" ] && [ -z "${es_url}" ]; then
        warn "storage=elasticsearch 但未提供 --es-url，默认使用 http://127.0.0.1:9200"
        es_url="http://127.0.0.1:9200"
    fi
    case "${retention}" in
        *[!0-9]*) die "--retention-days 必须是数字，收到：${retention}" ;;
    esac

    if [ -f "${INSTALL_DIR}/.env" ]; then
        log "已存在 ${INSTALL_DIR}/.env，保留原有配置并按参数增量更新"
        [ "${DRY_RUN}" = "1" ] || cp -a "${INSTALL_DIR}/.env" "${INSTALL_DIR}/.env.bak"
        # 令牌：显式指定则覆盖；否则仅在为空时补一个随机值
        if [ -n "${AGENT_TOKEN}" ]; then
            env_report_change AGENT_TOKEN "$(env_get AGENT_TOKEN)" "${AGENT_TOKEN}"
            env_set AGENT_TOKEN "${AGENT_TOKEN}"
        elif [ -z "$(env_get AGENT_TOKEN)" ]; then
            token="$(gen_token)"
            warn "检测到 AGENT_TOKEN 为空，已补写随机令牌"
            env_set AGENT_TOKEN "${token}"
        fi
        env_set SERVICE_PORT "${SERVICE_PORT}"
        env_set STORAGE_BACKEND "${storage}"
        env_set ES_RETENTION_DAYS "${retention}"
        [ -n "${es_url}" ] && env_set ES_URL "${es_url}"
        env_set LOCAL_TIMEZONE "${tz}"
        env_set ADMIN_USERNAME "${admin_user}"
        [ -n "${ADMIN_PASSWORD}" ] && env_set ADMIN_PASSWORD "${ADMIN_PASSWORD}"
        # 老版本 .env 缺少的项补齐（绝对路径，避免落到 backend/data/ 下）
        if [ -z "$(env_get OPS_DB_PATH)" ]; then
            env_set OPS_DB_PATH "${INSTALL_DIR}/data/ops.db"
            log "已在 .env 中补写 OPS_DB_PATH=${INSTALL_DIR}/data/ops.db"
        fi
        if [ -z "$(env_get ASSET_AUTO_DISCOVERY)" ]; then
            env_set ASSET_AUTO_DISCOVERY "true"
            env_set RISK_HALF_LIFE_HOURS "24"
            env_set AUDIT_RETENTION_DAYS "180"
            log "已在 .env 中补写资产与风险量化默认配置"
        fi
        [ -z "$(env_get FRONTEND_DIST)" ] && env_set FRONTEND_DIST "${INSTALL_DIR}/frontend/dist"
    else
        if [ "${DRY_RUN}" = "1" ]; then
            log "[dry-run] 将生成 ${INSTALL_DIR}/.env（端口 ${SERVICE_PORT}，存储 ${storage}，时区 ${tz}）"
        else
            log "生成配置文件 ${INSTALL_DIR}/.env ..."
            create_env_file "${storage}" "${es_url}" "${retention}" "${tz}" \
                "${admin_user}" "${AGENT_TOKEN:-$(gen_token)}" "${ADMIN_PASSWORD}"
            log "配置已写入 ${INSTALL_DIR}/.env"
        fi
    fi

    # 统一应用 --set KEY=VALUE（优先级最高，覆盖上面所有写入）
    local pair="" key="" value="" before=""
    if [ "${#ENV_OVERRIDES[@]}" -gt 0 ]; then
        for pair in "${ENV_OVERRIDES[@]}"; do
            case "${pair}" in
                *=*) ;;
                *) die "--set 需要 KEY=VALUE 格式，收到：${pair}" ;;
            esac
            key="${pair%%=*}"
            value="${pair#*=}"
            [ -n "${key}" ] || die "--set 的键不能为空：${pair}"
            before="$(env_get "${key}")"
            env_report_change "${key}" "${before}" "${value}"
            env_set "${key}" "${value}"
        done
    fi

    # --set 可能改了端口，这里以 .env 的最终值为准
    local final_port=""
    final_port="$(env_get SERVICE_PORT)"
    if [ -n "${final_port}" ]; then
        SERVICE_PORT="${final_port}"
    fi
}

# ============================================================
# 十三、systemd 与健康检查
# ============================================================
install_service() {
    ensure_systemd
    log "安装 systemd 服务 ..."
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将写入 /etc/systemd/system/${SERVICE_NAME}.service（端口 ${SERVICE_PORT}）"
        return 0
    fi
    sed -e "s#/opt/mini-siem#${INSTALL_DIR}#g" \
        "${SCRIPT_DIR}/${SERVICE_NAME}.service" > "/etc/systemd/system/${SERVICE_NAME}.service"
    # uvicorn 的端口只能通过命令行参数给，这里从 .env 的 SERVICE_PORT 同步过来
    sed -i "s#--port [0-9]\{1,\}#--port ${SERVICE_PORT}#" "/etc/systemd/system/${SERVICE_NAME}.service"
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}"
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1
    systemctl restart "${SERVICE_NAME}"
}

# 只同步 unit 里的端口（config 改端口时用），不重装整个 unit
sync_service_port() {
    local unit="/etc/systemd/system/${SERVICE_NAME}.service"
    [ -f "${unit}" ] || return 0
    if grep -q -- "--port ${SERVICE_PORT}\b" "${unit}" 2>/dev/null; then
        return 0
    fi
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将把 ${unit} 的 --port 改为 ${SERVICE_PORT}"
        return 0
    fi
    sed -i "s#--port [0-9]\{1,\}#--port ${SERVICE_PORT}#" "${unit}"
    log "已同步 systemd unit 端口为 ${SERVICE_PORT}"
    systemctl daemon-reload
}

wait_healthy() {
    local timeout="${1:-60}" i=0 body="" health_url=""
    health_url="http://127.0.0.1:${SERVICE_PORT}/api/v1/health"
    log "等待服务就绪（${health_url}，最多 ${timeout} 秒）..."
    for i in $(seq 1 "${timeout}"); do
        if command -v curl >/dev/null 2>&1; then
            if body="$(curl -fsS --max-time 3 "${health_url}" 2>/dev/null)"; then
                log "健康检查通过：${body}"
                return 0
            fi
        elif [ -x "${INSTALL_DIR}/venv/bin/python" ]; then
            # ensure_base_packages 正常会装上 curl；没有时用 venv 的 python 兜底
            if "${INSTALL_DIR}/venv/bin/python" -c 'import sys,urllib.request; sys.exit(0 if urllib.request.urlopen(sys.argv[1], timeout=3).getcode() == 200 else 1)' "${health_url}" >/dev/null 2>&1; then
                log "健康检查通过（/api/v1/health 返回 200）"
                return 0
            fi
        fi
        sleep 1
    done
    warn "健康检查超时（${timeout} 秒内 /api/v1/health 未返回 200）"
    return 1
}

health_failure_report() {
    warn "服务已安装（systemd unit 已写入并 enable），但启动失败或健康检查未通过。"
    warn "最近 40 行日志："
    journalctl -u "${SERVICE_NAME}" -n 40 --no-pager 2>/dev/null | sed 's/^/    /' || true
    echo
    warn "手动排查命令："
    echo "    systemctl status ${SERVICE_NAME} --no-pager -l"
    echo "    journalctl -u ${SERVICE_NAME} -n 200 --no-pager"
    echo "    systemctl restart ${SERVICE_NAME} && journalctl -u ${SERVICE_NAME} -f"
    echo "    cat ${INSTALL_DIR}/.env"
    echo "    cd ${INSTALL_DIR}/backend && ${INSTALL_DIR}/venv/bin/python -c 'import app.main'"
    echo
    warn "修复后直接重跑 install 即可（脚本幂等，不会覆盖已有数据）"
}

smoke_test() {
    log "自检：导入后端应用（提前发现 Python 版本/依赖问题）..."
    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将执行：cd backend && venv/bin/python -c 'import app.main'"
        return 0
    fi
    local out=""
    out="$( cd "${INSTALL_DIR}/backend" && "${INSTALL_DIR}/venv/bin/python" -c 'import app.main' 2>&1 )" && {
        log "后端导入正常"
        return 0
    }
    warn "后端导入失败，最近输出："
    printf '%s\n' "${out}" | tail -n 20 | sed 's/^/    /'
    die "后端无法启动（最常见原因是 Python 版本低于 ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}）。修复后重跑即可，已生成的数据不受影响"
}

# ============================================================
# 十四、子命令：check
# ============================================================
cmd_check() {
    detect_environment
    print_env_report
    echo
    if [ "${HAS_SYSTEMD}" != "1" ]; then
        warn "结论：当前环境缺少 systemd，本脚本无法完成安装。请改用：docker compose up -d --build"
        return 1
    fi
    if [ "${PKG}" = "" ]; then
        warn "结论：未识别包管理器，安装时需要你手动补齐 curl/tar/gzip 与 Python 3.10+"
    fi
    if [ "${PORT_STATE}" = "被其它进程占用（冲突，需换端口）" ]; then
        warn "结论：端口 ${SERVICE_PORT} 已被占用，安装时请加 --port <其它端口>"
    fi
    log "结论：环境可用于 install。执行：sudo bash deploy/install.sh install -y"
    return 0
}

# ============================================================
# 十五、子命令：install（默认）
# ============================================================
cmd_install() {
    require_root
    # 任何写操作之前先做目录守卫（后面有 rm -rf / chown -R）
    guard_install_dir
    detect_environment
    print_env_report

    if [ "${DRY_RUN}" = "1" ]; then
        warn "dry-run 模式：只做检测与计划，不会改动系统"
    fi

    step "1/7 环境预检"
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
    if [ "${DRY_RUN}" = "1" ]; then
        echo
        log "dry-run 结束：未做任何修改。去掉 --dry-run 即可真正执行。"
        return 0
    fi
    if ! wait_healthy 60; then
        health_failure_report
        return 1
    fi

    print_success
}

print_success() {
    local admin_line=""
    admin_line="$(env_get ADMIN_USERNAME)"
    [ -n "${admin_line}" ] || admin_line="admin"
    echo
    log "部署完成！"
    echo "  访问地址 ： http://<服务器IP>:${SERVICE_PORT}/"
    echo "  登录账号 ： ${admin_line}（初始密码在服务启动日志中，仅打印一次）"
    echo "            查看命令：journalctl -u ${SERVICE_NAME} -n 30 | grep 初始密码"
    echo "  采集令牌 ： 见 ${INSTALL_DIR}/.env 中的 AGENT_TOKEN"
    echo "  升级备份 ： ${INSTALL_DIR}/backups/（每次重跑自动备份 data 与 .env）"
    echo "  查看状态 ： systemctl status ${SERVICE_NAME}"
    echo "  查看日志 ： journalctl -u ${SERVICE_NAME} -f"
    echo "  修改配置 ： sudo bash deploy/install.sh config --set KEY=VALUE（自动重启）"
    echo "             或编辑 ${INSTALL_DIR}/.env 后 systemctl restart ${SERVICE_NAME}"
    echo "  忘记密码 ： cd ${INSTALL_DIR}/backend && ../venv/bin/python reset_admin.py"
    echo "  采集 Agent：需另外部署 agent/siem_agent.py（本脚本不安装），见 README「采集 Agent」一节"
    echo
    warn "如服务器有安全组/防火墙，请放行 TCP ${SERVICE_PORT} 端口"
}

# ============================================================
# 十六、子命令：config（安装后改配置）
# ============================================================
cmd_config() {
    require_root
    guard_install_dir
    [ -f "${INSTALL_DIR}/.env" ] || die "${INSTALL_DIR}/.env 不存在，请先执行 install"

    # 没有任何配置参数时直接退出：否则会走一遍「写回相同值 + 重启服务」，
    # 白白抖动一次线上服务（健康检查窗口内接口会短暂不可用）。
    if [ "${PARAMS_GIVEN}" = "0" ]; then
        warn "未指定任何配置项，未做修改。"
        echo "  查看当前值：sudo bash deploy/install.sh status"
        echo "  修改示例  ：sudo bash deploy/install.sh config --set LOG_LEVEL=DEBUG"
        echo "  修改端口  ：sudo bash deploy/install.sh config --port 9000"
        return 0
    fi

    detect_environment

    step "修改配置"
    log "配置文件：${INSTALL_DIR}/.env"
    local old_port=""
    old_port="$(env_get SERVICE_PORT)"
    [ -n "${old_port}" ] || old_port="8000"

    # 端口冲突预检：只在新端口与当前端口不同时检查
    if [ "${SERVICE_PORT}" != "${old_port}" ] && port_busy "${SERVICE_PORT}"; then
        if ! port_owned_by_mini_siem "${SERVICE_PORT}"; then
            die "新端口 ${SERVICE_PORT} 已被其它进程占用，请换一个"
        fi
    fi

    write_env
    sync_service_port

    if [ "${DRY_RUN}" = "1" ]; then
        echo
        log "dry-run 结束：未修改任何配置。"
        return 0
    fi

    step "重启服务使配置生效"
    systemctl restart "${SERVICE_NAME}"
    if ! wait_healthy 60; then
        warn "重启后健康检查未通过，最近日志："
        journalctl -u "${SERVICE_NAME}" -n 40 --no-pager 2>/dev/null | sed 's/^/    /' || true
        warn "配置已写入但服务异常；修复 .env 后执行 systemctl restart ${SERVICE_NAME}"
        return 1
    fi
    echo
    log "配置已生效（端口 ${SERVICE_PORT}，存储 $(env_get STORAGE_BACKEND)）"
    echo "  备份文件 ： ${INSTALL_DIR}/.env.bak"
    echo "  查看服务 ： systemctl status ${SERVICE_NAME}"
}

# ============================================================
# 十七、子命令：status
# ============================================================
cmd_status() {
    detect_environment
    if [ "${EXISTING_INSTALL}" != "1" ]; then
        warn "未检测到安装（${INSTALL_DIR} 下无 .env / data）。请先执行 install"
        return 1
    fi
    step "安装状态"
    kv "安装目录" "${RESOLVED_INSTALL_DIR}"
    kv "存储后端" "$(env_get STORAGE_BACKEND)"
    kv "监听端口" "${SERVICE_PORT}"
    kv "本地时区" "$(env_get LOCAL_TIMEZONE)"
    kv "日志保留" "$(env_get ES_RETENTION_DAYS) 天"
    kv "采集开关" "$(env_get AGENT_INGEST_ENABLED)"
    local data_size=""
    if [ -d "${INSTALL_DIR}/data" ] && command -v du >/dev/null 2>&1; then
        data_size="$(du -sh "${INSTALL_DIR}/data" 2>/dev/null | awk '{print $1}')"
        kv "数据占用" "${data_size:-?}"
    fi
    local bk_count=0
    if [ -d "${INSTALL_DIR}/backups" ]; then
        bk_count="$(find "${INSTALL_DIR}/backups" -name 'backup-*.tar.gz' 2>/dev/null | wc -l)"
        kv "升级备份" "${bk_count} 个（${INSTALL_DIR}/backups）"
    fi

    step "服务状态"
    if [ "${HAS_SYSTEMD}" != "1" ]; then
        warn "无 systemd：本机不是用本脚本安装的服务，无法查询状态"
        return 1
    fi
    kv "服务单元" "${SERVICE_NAME}（${SERVICE_STATE}）"
    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        local main_pid="" uptime_info=""
        main_pid="$(systemctl show -p MainPID --value "${SERVICE_NAME}" 2>/dev/null || true)"
        kv "主进程PID" "${main_pid:-?}"
        uptime_info="$(systemctl show -p ActiveEnterTimestamp --value "${SERVICE_NAME}" 2>/dev/null || true)"
        [ -n "${uptime_info}" ] && kv "启动时间" "${uptime_info}"
        echo
        if wait_healthy 5; then
            echo
            log "状态正常：服务运行中且健康检查通过"
        else
            echo
            warn "服务进程在跑，但 /api/v1/health 未通过；查看：journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
            return 1
        fi
    else
        echo
        warn "服务未运行。查看原因：journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
        return 1
    fi
    return 0
}

# ============================================================
# 十八、子命令：uninstall
# ============================================================
cmd_uninstall() {
    require_root
    guard_install_dir
    detect_environment

    step "卸载 ${SERVICE_NAME}"
    if [ "${EXISTING_INSTALL}" != "1" ] && ! [ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]; then
        warn "未检测到安装（${INSTALL_DIR} 与 systemd unit 都不存在），无需卸载"
        return 0
    fi
    if [ "${PURGE}" = "1" ]; then
        warn "即将卸载并【删除全部数据】：${RESOLVED_INSTALL_DIR}/data 与 .env 都会丢失"
    else
        log "即将卸载服务与程序文件；data/ 与 .env 会保留"
    fi
    echo "  安装目录：${RESOLVED_INSTALL_DIR}"
    echo "  服务单元：/etc/systemd/system/${SERVICE_NAME}.service"
    echo "  系统用户：${SERVICE_USER}"
    ask "确认继续？" || { log "已取消"; return 0; }

    if [ "${DRY_RUN}" = "1" ]; then
        log "[dry-run] 将停止并禁用服务、删除 unit、删除程序文件（PURGE=${PURGE}）"
        return 0
    fi

    if [ "${HAS_SYSTEMD}" = "1" ]; then
        systemctl stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
        systemctl disable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    fi
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    [ "${HAS_SYSTEMD}" = "1" ] && systemctl daemon-reload >/dev/null 2>&1 || true

    if [ "${PURGE}" = "1" ]; then
        rm -rf "${RESOLVED_INSTALL_DIR}"
        log "已删除 ${RESOLVED_INSTALL_DIR}（含数据）"
        if id -u "${SERVICE_USER}" >/dev/null 2>&1; then
            if userdel "${SERVICE_USER}" >/dev/null 2>&1; then
                log "已删除系统用户 ${SERVICE_USER}"
            else
                warn "删除用户 ${SERVICE_USER} 失败，可手动执行：userdel ${SERVICE_USER}"
            fi
        fi
    else
        # 保留 data/ 与 .env，其余程序文件删除
        rm -rf "${RESOLVED_INSTALL_DIR}/backend" "${RESOLVED_INSTALL_DIR}/frontend" \
               "${RESOLVED_INSTALL_DIR}/venv" "${RESOLVED_INSTALL_DIR}/rules"
        log "已删除程序文件，保留：data/、.env、backups/"
        log "如需彻底清除：sudo bash deploy/install.sh uninstall --purge"
    fi
    log "卸载完成"
}

# ============================================================
# 十九、入口
# ============================================================
main() {
    parse_args "$@"
    case "${COMMAND}" in
        help|-h|--help) usage; exit 0 ;;
        check)      cmd_check ;;
        install)    cmd_install ;;
        config)     cmd_config ;;
        status)     cmd_status ;;
        uninstall)  cmd_uninstall ;;
        *)          die "未知命令：${COMMAND}（用 --help 查看）" ;;
    esac
}

# 允许被 source 做单元测试（不自动执行 main）
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
