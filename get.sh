#!/usr/bin/env bash
# ARTEX-Pro 修改版一键安装器：Linux / macOS 原生二进制 + 本地 PostgreSQL。
# 用法：curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash
set -euo pipefail

REPO_OWNER="${ARTEX_REPO_OWNER:-huocai250}"
REPO_NAME="${ARTEX_REPO_NAME:-ARTEX-Pro}"

VERSION="${ARTEX_VERSION:-}"
INSTALL_HOME="${ARTEX_HOME:-$HOME/.artex-pro}"
BIND_ADDR="${ARTEX_BIND:-127.0.0.1}"
HTTP_PORT="${ARTEX_HTTP_PORT:-8787}"
PROXY_PORT="${ARTEX_PROXY_PORT:-8788}"
DB_PORT="${ARTEX_DB_PORT:-15432}"
DB_DSN="${ARTEX_PG_DSN:-}"
PG_CONTAINER="${ARTEX_PG_CONTAINER:-artex-pro-pg}"
PG_VOLUME="${ARTEX_PG_VOLUME:-artex-pro-pgdata}"
PG_IMAGE="${ARTEX_POSTGRES_IMAGE:-postgres:16-alpine}"
NO_START="${ARTEX_NO_START:-0}"
FOREGROUND="${ARTEX_FOREGROUND:-0}"
DOCKER=(docker)

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ARTEX-Pro 修改版一键安装器（Linux / macOS）

默认行为：下载 huocai250/ARTEX-Pro 最新 Release，校验 SHA-256，安装到
~/.artex-pro，使用 Docker 启动本地 PostgreSQL，再启动 ARTEX-Pro。

常用环境变量：
  ARTEX_VERSION=v0.3.21           指定 Release 标签（默认取 latest，正式版 X.Y.Z / 测试版 X.Y.Z-rc.N）
  ARTEX_HOME="$HOME/.artex-pro"    安装目录，升级保留其中的 config.json 与 data/
  ARTEX_BIND=0.0.0.0               HTTP 监听地址（默认仅 127.0.0.1）
  ARTEX_HTTP_PORT=8787             Web/API 端口
  ARTEX_PROXY_PORT=8788            流量录制代理端口
  ARTEX_DB_PORT=15432              Docker 中 PostgreSQL 映射到本机的端口
  ARTEX_PG_DSN=postgres://...      使用已有 PostgreSQL；设置后不再创建 Docker 数据库
  ARTEX_PG_CONTAINER=artex-pro-pg  本地数据库容器名
  ARTEX_PG_VOLUME=artex-pro-pgdata 本地数据库卷名
  ARTEX_NO_START=1                 只安装、不启动
  ARTEX_FOREGROUND=1               前台运行 start.sh（便于查看日志）
  ARTEX_RESTART=1                  安装后重启本安装器记录的旧进程

示例：
  curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash
  ARTEX_PG_DSN='postgres://artex:pass@127.0.0.1:5432/artex?sslmode=disable' bash get.sh

说明：原生二进制不包含容器专用的 ZAP、sqlmap、ffuf、nuclei；它们需要另行安装或使用容器环境。
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || die "--version 需要参数"; VERSION="$2"; shift 2 ;;
    --dir) [ "$#" -ge 2 ] || die "--dir 需要参数"; INSTALL_HOME="$2"; shift 2 ;;
    --http-port) [ "$#" -ge 2 ] || die "--http-port 需要参数"; HTTP_PORT="$2"; shift 2 ;;
    --proxy-port) [ "$#" -ge 2 ] || die "--proxy-port 需要参数"; PROXY_PORT="$2"; shift 2 ;;
    --db-port) [ "$#" -ge 2 ] || die "--db-port 需要参数"; DB_PORT="$2"; shift 2 ;;
    --db-dsn) [ "$#" -ge 2 ] || die "--db-dsn 需要参数"; DB_DSN="$2"; shift 2 ;;
    --no-start) NO_START=1; shift ;;
    --foreground) FOREGROUND=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
done

for port in "$HTTP_PORT" "$PROXY_PORT" "$DB_PORT"; do
  case "$port" in
    ''|*[!0-9]*) die "端口必须是数字：$port" ;;
  esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "端口超出范围：$port"
done

os="$(uname -s)"
case "$os" in
  Linux) os="linux" ;;
  Darwin) os="darwin" ;;
  *) die "仅支持 Linux 或 macOS；Windows 请使用 get.ps1 或 get.cmd" ;;
esac

machine="$(uname -m)"
case "$machine" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) die "不支持的 CPU 架构：$machine（支持 amd64、arm64）" ;;
esac

command -v curl >/dev/null 2>&1 || die "缺少 curl，请先安装 curl"
command -v unzip >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1 || die "缺少 unzip（或 python3），无法解压 Release"

latest_api="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
if [ -z "$VERSION" ]; then
  info "查询最新 Release"
  latest_json="$(curl -fsSL --connect-timeout 20 --max-time 60 -H 'Accept: application/vnd.github+json' -H 'User-Agent: artex-pro-installer' "$latest_api")" || die "无法查询 Release，请检查网络或使用 ARTEX_VERSION 指定版本"
  VERSION="$(printf '%s' "$latest_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$VERSION" ] || die "无法解析最新 Release 标签"
fi
if ! [[ "$VERSION" =~ ^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]]; then
  die "版本标签 ${VERSION} 不符合规则：正式版 X.Y.Z，测试版 X.Y.Z-rc.N（N 为正整数）"
fi
version="${VERSION#v}"
asset="artex-${version}-${os}-${arch}.zip"
download_base="${ARTEX_DOWNLOAD_BASE:-https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${VERSION}}"
download_base="${download_base%/}"
zip_url="${download_base}/${asset}"
sums_url="${download_base}/SHA256SUMS"

mkdir -p "$INSTALL_HOME"
INSTALL_HOME="$(cd "$INSTALL_HOME" && pwd -P)"
chmod 700 "$INSTALL_HOME" 2>/dev/null || true
tmp="$(mktemp -d "${TMPDIR:-/tmp}/artex-install.XXXXXX")"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT

info "下载 ${asset}"
curl -fL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 900 -o "$tmp/$asset" "$zip_url" || die "下载失败：$zip_url"
curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/SHA256SUMS" "$sums_url" || die "下载 SHA256SUMS 失败"

expected="$(awk -v name="$asset" '$2 == name || $2 == ("*" name) { print tolower($1); exit }' "$tmp/SHA256SUMS")"
case "$expected" in
  ''|*[!0-9a-f]*) die "SHA256SUMS 中未找到 ${asset} 的有效校验值" ;;
esac
[ "${#expected}" -eq 64 ] || die "SHA256SUMS 中 ${asset} 的校验值长度异常"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$asset" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmp/$asset" | awk '{print tolower($1)}')"
else
  die "缺少 sha256sum 或 shasum，无法校验下载文件"
fi
[ "$actual" = "$expected" ] || die "SHA-256 校验失败：${asset}"
ok "SHA-256 校验通过"

mkdir -p "$tmp/extract"
if command -v unzip >/dev/null 2>&1; then
  unzip -q "$tmp/$asset" -d "$tmp/extract"
else
  python3 -m zipfile -e "$tmp/$asset" "$tmp/extract"
fi
root="$tmp/extract/artex-${version}-${os}-${arch}"
[ -d "$root" ] || root="$(find "$tmp/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
[ -n "$root" ] && [ -f "$root/start.sh" ] && [ -f "$root/artex" ] || die "Release 压缩包结构异常"
chmod +x "$root/start.sh" "$root/artex"

app="$INSTALL_HOME/app"
new_app="$INSTALL_HOME/.app.new"
old_app="$INSTALL_HOME/.app.old"
rm -rf "$new_app" "$old_app"
mv "$root" "$new_app"
if [ -d "$app" ]; then
  mv "$app" "$old_app"
fi
if ! mv "$new_app" "$app"; then
  if [ -d "$old_app" ] && [ ! -d "$app" ]; then mv "$old_app" "$app"; fi
  die "安装新版本失败，已尝试恢复旧版本"
fi
rm -rf "$old_app"
ok "程序已安装到 ${app}"

data_dir="$INSTALL_HOME/data"
config_path="$INSTALL_HOME/config.json"
log_path="$INSTALL_HOME/artex.log"
pid_file="$INSTALL_HOME/artex.pid"
mkdir -p "$data_dir"
chmod 700 "$data_dir" 2>/dev/null || true
printf '%s\n' "$VERSION" > "$INSTALL_HOME/.version"

docker_ready() { "${DOCKER[@]}" info >/dev/null 2>&1; }

provision_database() {
  command -v docker >/dev/null 2>&1 || die "未检测到 Docker。请安装并启动 Docker Desktop/Engine，或设置 ARTEX_PG_DSN 使用已有 PostgreSQL"
  if ! docker_ready; then
    if [ "$os" = "linux" ] && command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then
      DOCKER=(sudo -n docker)
    else
      die "Docker 不可用。请启动 Docker 服务并确保当前用户可运行 docker（或配置 ARTEX_PG_DSN）"
    fi
  fi

  local password=""
  if "${DOCKER[@]}" container inspect "$PG_CONTAINER" >/dev/null 2>&1; then
    local label
    label="$("${DOCKER[@]}" inspect --format '{{ index .Config.Labels "com.artex-pro.installer" }}' "$PG_CONTAINER")"
    [ "$label" = "1" ] || die "容器 ${PG_CONTAINER} 已存在且不是本安装器创建的；请设置 ARTEX_PG_CONTAINER 换名或手动处理"
    if [ "$("${DOCKER[@]}" inspect --format '{{.State.Running}}' "$PG_CONTAINER")" != "true" ]; then
      "${DOCKER[@]}" start "$PG_CONTAINER" >/dev/null
    fi
    password="$("${DOCKER[@]}" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$PG_CONTAINER" | sed -n 's/^POSTGRES_PASSWORD=//p' | head -n 1)"
    [ -n "$password" ] || die "无法从已有容器 ${PG_CONTAINER} 读取数据库密码；请恢复 config.json 或手动配置"
    info "复用本地数据库容器 ${PG_CONTAINER}"
  else
    password="$(od -An -N24 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || true)"
    if [ -z "$password" ] && command -v openssl >/dev/null 2>&1; then password="$(openssl rand -hex 24)"; fi
    [ -n "$password" ] || die "无法生成随机数据库密码"
    "${DOCKER[@]}" volume create "$PG_VOLUME" >/dev/null || die "创建数据库卷失败"
    printf 'POSTGRES_PASSWORD=%s\n' "$password" > "$tmp/pg.env"
    chmod 600 "$tmp/pg.env"
    info "启动本地 PostgreSQL 容器 ${PG_CONTAINER}（仅监听 127.0.0.1:${DB_PORT}）"
    "${DOCKER[@]}" run -d --name "$PG_CONTAINER" \
      --label com.artex-pro.installer=1 --restart unless-stopped \
      -p "127.0.0.1:${DB_PORT}:5432" \
      --env-file "$tmp/pg.env" \
      -e POSTGRES_USER=artex -e POSTGRES_DB=artex \
      -v "${PG_VOLUME}:/var/lib/postgresql/data" "$PG_IMAGE" >/dev/null || die "启动 PostgreSQL 容器失败（端口 ${DB_PORT} 可能被占用）"
  fi

  local ready=0
  for _ in $(seq 1 60); do
    if "${DOCKER[@]}" exec "$PG_CONTAINER" pg_isready -U artex -d artex >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" -eq 1 ] || die "PostgreSQL 未在预期时间内就绪；查看：${DOCKER[*]} logs ${PG_CONTAINER}"

  local old_umask
  old_umask="$(umask)"
  umask 077
  cat > "$config_path" <<JSON
{
  "database": {
    "host": "127.0.0.1",
    "port": ${DB_PORT},
    "user": "artex",
    "password": "${password}",
    "dbname": "artex",
    "sslmode": "disable"
  }
}
JSON
  umask "$old_umask"
  ok "已生成本地数据库配置 ${config_path}（请勿公开此文件）"
}

if [ -n "$DB_DSN" ]; then
  export ARTEX_PG_DSN="$DB_DSN"
  info "使用 ARTEX_PG_DSN 指定的外部 PostgreSQL"
elif [ -f "$config_path" ]; then
  info "保留已有配置 ${config_path}"
else
  provision_database
fi

if [ "$NO_START" = "1" ]; then
  ok "安装完成（未启动）"
  printf '手动启动：cd "%s" && ARTEX_CONFIG="%s" ./start.sh -addr "%s:%s" -proxy "127.0.0.1:%s" -data "%s"\n' "$app" "$config_path" "$BIND_ADDR" "$HTTP_PORT" "$PROXY_PORT" "$data_dir"
  exit 0
fi

[ -f "$config_path" ] && export ARTEX_CONFIG="$config_path"

old_pid=""
if [ -f "$pid_file" ]; then old_pid="$(cat "$pid_file" 2>/dev/null || true)"; fi
if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
  if [ "${ARTEX_RESTART:-0}" = "1" ]; then
    info "停止旧进程 ${old_pid}"
    kill -TERM "$old_pid" 2>/dev/null || true
    for _ in $(seq 1 15); do kill -0 "$old_pid" 2>/dev/null || break; sleep 1; done
    if kill -0 "$old_pid" 2>/dev/null; then kill -KILL "$old_pid" 2>/dev/null || true; fi
  else
    warn "检测到已由本安装器启动的进程 PID ${old_pid} 仍在运行；本次仅更新文件、不重复启动"
    warn "设置 ARTEX_RESTART=1 重跑可重启，或停止后执行：cd \"${app}\" && ./start.sh"
    exit 0
  fi
fi

start_args=(-addr "${BIND_ADDR}:${HTTP_PORT}" -proxy "127.0.0.1:${PROXY_PORT}" -data "$data_dir")
if [ "$FOREGROUND" = "1" ]; then
  info "前台启动 ARTEX-Pro（Ctrl-C 停止）"
  cd "$app"
  exec ./start.sh "${start_args[@]}"
fi

info "后台启动 ARTEX-Pro"
(
  cd "$app"
  nohup ./start.sh "${start_args[@]}" >>"$log_path" 2>&1 </dev/null &
  echo "$!" > "$pid_file"
)

ready=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${HTTP_PORT}/api/health" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  if [ -f "$pid_file" ]; then kill -TERM "$(cat "$pid_file")" 2>/dev/null || true; fi
  warn "健康检查失败；最近日志："
  tail -n 40 "$log_path" >&2 || true
  die "ARTEX-Pro 未能启动，请根据日志排查（常见原因：端口被占用或模型/数据库配置问题）"
fi

ok "ARTEX-Pro ${VERSION} 已启动"
printf '  初始化管理员：http://127.0.0.1:%s/setup\n' "$HTTP_PORT"
printf '  访问地址：    http://127.0.0.1:%s\n' "$HTTP_PORT"
printf '  安装目录：    %s\n' "$INSTALL_HOME"
printf '  数据目录：    %s\n' "$data_dir"
printf '  日志文件：    %s\n' "$log_path"
printf '  停止服务：    kill "$(cat %s)"\n' "$pid_file"
warn "原生二进制包不含 ZAP、sqlmap、ffuf、nuclei；需要这些工具请另行安装或使用容器环境。"
