#!/usr/bin/env bash
# ARTEX-Pro 全平台懒人安装器（Linux / macOS）。
# 默认安装完整版：ARTEX + 便携 PostgreSQL + ZAP/JRE + sqlmap + ffuf + nuclei。
# 无需 Docker 或预装 Go/Node/Java/PostgreSQL。
set -Eeuo pipefail

REPO_OWNER="${ARTEX_REPO_OWNER:-huocai250}"
REPO_NAME="${ARTEX_REPO_NAME:-ARTEX-Pro}"
VERSION="${ARTEX_VERSION:-0.3.21}"
BUNDLE="${ARTEX_BUNDLE:-full}"
INSTALL_HOME="${ARTEX_HOME:-$HOME/.artex-pro}"
BIND_ADDR="${ARTEX_BIND:-127.0.0.1}"
HTTP_PORT="${ARTEX_HTTP_PORT:-8787}"
PROXY_PORT="${ARTEX_PROXY_PORT:-8788}"
DB_PORT="${ARTEX_DB_PORT:-15432}"
DB_DSN="${ARTEX_PG_DSN:-}"
NO_START="${ARTEX_NO_START:-0}"
NO_AUTOSTART="${ARTEX_NO_AUTOSTART:-0}"
FOREGROUND="${ARTEX_FOREGROUND:-0}"
DB_IMAGE_NOTE=""

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
ARTEX-Pro 懒人一键安装器（Linux / macOS）

默认：安装当前脚本版本的完整版到 ~/.artex-pro，自带数据库与安全工具，
生成配置、启动服务并注册开机自启；无需 Docker、Go、Node、Java、PostgreSQL。

常用参数（也可用同名 ARTEX_* 环境变量）：
  --version <X.Y.Z[-rc.N]>   指定 Release 版本（默认 0.3.21）
  --dir <路径>               安装目录（默认 ~/.artex-pro）
  --full / --lite            完整版（默认，内置全部工具）或极简版（仅 ARTEX）
  --no-tools                 等同于 --lite
  --http-port <端口>         Web/API 端口（默认 8787）
  --proxy-port <端口>        流量代理端口（默认 8788）
  --db-port <端口>           内置 PostgreSQL 端口（默认 15432）
  --db-dsn <postgres://...>  使用已有 PostgreSQL，不初始化内置数据库
  --bind <地址>              HTTP 监听地址（默认 127.0.0.1）
  --no-start                 只安装配置，不启动
  --no-autostart             不注册开机自启（systemd/launchd）
  --foreground               前台运行（便于查看日志）
  -h, --help                 显示帮助

环境变量：ARTEX_VERSION、ARTEX_HOME、ARTEX_BUNDLE=full|lite、ARTEX_PG_DSN、
ARTEX_HTTP_PORT、ARTEX_PROXY_PORT、ARTEX_DB_PORT、ARTEX_BIND、ARTEX_NO_START、
ARTEX_NO_AUTOSTART、ARTEX_FOREGROUND、ARTEX_DOWNLOAD_BASE。

示例：
  curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash
  ARTEX_BUNDLE=lite ARTEX_PG_DSN='postgres://artex:pass@127.0.0.1:5432/artex?sslmode=disable' bash get.sh
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || die "--version 需要参数"; VERSION="$2"; shift 2 ;;
    --dir) [ "$#" -ge 2 ] || die "--dir 需要参数"; INSTALL_HOME="$2"; shift 2 ;;
    --full) BUNDLE="full"; shift ;;
    --lite|--no-tools) BUNDLE="lite"; shift ;;
    --http-port) [ "$#" -ge 2 ] || die "--http-port 需要参数"; HTTP_PORT="$2"; shift 2 ;;
    --proxy-port) [ "$#" -ge 2 ] || die "--proxy-port 需要参数"; PROXY_PORT="$2"; shift 2 ;;
    --db-port) [ "$#" -ge 2 ] || die "--db-port 需要参数"; DB_PORT="$2"; shift 2 ;;
    --db-dsn) [ "$#" -ge 2 ] || die "--db-dsn 需要参数"; DB_DSN="$2"; shift 2 ;;
    --bind) [ "$#" -ge 2 ] || die "--bind 需要参数"; BIND_ADDR="$2"; shift 2 ;;
    --no-start) NO_START=1; shift ;;
    --no-autostart) NO_AUTOSTART=1; shift ;;
    --foreground) FOREGROUND=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
done

case "$BUNDLE" in full|lite) ;; *) die "ARTEX_BUNDLE 只能是 full 或 lite" ;; esac
for port in "$HTTP_PORT" "$PROXY_PORT" "$DB_PORT"; do
  case "$port" in ''|*[!0-9]*) die "端口必须是数字：$port" ;; esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "端口超出范围：$port"
done

case "$(uname -s)" in
  Linux) os="linux" ;;
  Darwin) os="darwin" ;;
  *) die "仅支持 Linux 或 macOS；Windows 请使用 get.ps1 / get.cmd" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) die "不支持的 CPU 架构：$(uname -m)（支持 amd64、arm64）" ;;
esac

if ! [[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]]; then
  die "版本不符合规则：正式版 X.Y.Z，测试版 X.Y.Z-rc.N"
fi
tag="v${VERSION}"
asset="artex-pro-${VERSION}-${BUNDLE}-${os}-${arch}.tar.gz"
download_base="${ARTEX_DOWNLOAD_BASE:-https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${tag}}"
download_base="${download_base%/}"

command -v curl >/dev/null 2>&1 || die "缺少 curl，请先安装 curl"
command -v tar >/dev/null 2>&1 || die "缺少 tar，无法解压安装包"

mkdir -p "$INSTALL_HOME"
INSTALL_HOME="$(cd "$INSTALL_HOME" && pwd -P)"
chmod 700 "$INSTALL_HOME" 2>/dev/null || true
app="$INSTALL_HOME/app"
data_dir="$INSTALL_HOME/data"
config_path="$INSTALL_HOME/config.json"
env_file="$INSTALL_HOME/install.env"
log_path="$INSTALL_HOME/artex.log"
pid_file="$INSTALL_HOME/artex.pid"

if [ "$BUNDLE" = "lite" ] && [ -z "$DB_DSN" ] && [ ! -f "$config_path" ]; then
  die "极简版不含内置数据库，请提供 --db-dsn/ARTEX_PG_DSN 或已有 config.json；零依赖部署请使用默认完整版"
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/artex-install.XXXXXX")"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
trap 'die "安装中断（第 ${LINENO} 行）"' ERR

info "下载 ARTEX-Pro ${VERSION} ${BUNDLE} 版（${os}/${arch}）"
curl -fL --retry 4 --retry-delay 2 --connect-timeout 20 --max-time 1800 -o "$tmp/$asset" "$download_base/$asset" \
  || die "下载失败：$download_base/$asset"
curl -fsSL --retry 4 --connect-timeout 20 -o "$tmp/SHA256SUMS" "$download_base/SHA256SUMS" \
  || die "下载 SHA256SUMS 失败"

expected="$(awk -v name="$asset" '$2 == name || $2 == ("*" name) { print tolower($1); exit }' "$tmp/SHA256SUMS")"
case "$expected" in ''|*[!0-9a-f]*) die "SHA256SUMS 中未找到 ${asset} 的有效校验值" ;; esac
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
tar -xzf "$tmp/$asset" -C "$tmp/extract"
root="$tmp/extract/artex"
[ -f "$root/artex" ] && [ -f "$root/start.sh" ] || die "安装包结构异常：缺少 artex 或 start.sh"
chmod +x "$root/artex" "$root/start.sh"
if [ -f "$root/tools/zap/zap.sh" ]; then chmod +x "$root/tools/zap/zap.sh"; fi
if [ -f "$root/tools/sqlmap/sqlmap" ]; then chmod +x "$root/tools/sqlmap/sqlmap"; fi
if [ -d "$root/tools/postgres/bin" ]; then chmod +x "$root/tools/postgres/bin/"* 2>/dev/null || true; fi

stop_old_process() {
  if [ -f "$pid_file" ]; then
    local old_pid
    old_pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      info "停止旧 ARTEX 进程 ${old_pid}"
      kill -TERM "$old_pid" 2>/dev/null || true
      for _ in $(seq 1 15); do kill -0 "$old_pid" 2>/dev/null || break; sleep 1; done
      if kill -0 "$old_pid" 2>/dev/null; then kill -KILL "$old_pid" 2>/dev/null || true; fi
    fi
    rm -f "$pid_file"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet artex-pro.service 2>/dev/null; then
    systemctl --user stop artex-pro.service >/dev/null 2>&1 || true
  fi
}
stop_old_process

new_app="$INSTALL_HOME/.app.new"
old_app="$INSTALL_HOME/.app.old"
rm -rf "$new_app" "$old_app"
mv "$root" "$new_app"
if [ -d "$app" ]; then mv "$app" "$old_app"; fi
if ! mv "$new_app" "$app"; then
  if [ -d "$old_app" ] && [ ! -d "$app" ]; then mv "$old_app" "$app"; fi
  die "安装新版本失败，已尝试恢复旧版本"
fi
rm -rf "$old_app"
ok "程序已安装到 ${app}"

mkdir -p "$data_dir"
chmod 700 "$data_dir" 2>/dev/null || true

pg_root="$app/tools/postgres"
pg_bin="$pg_root/bin"
pgdata="$data_dir/pgdata"
pg_log="$INSTALL_HOME/postgres.log"

setup_env_file() {
  local old_umask
  old_umask="$(umask)"
  umask 077
  {
    printf 'export ARTEX_DB_PORT=%q\n' "$DB_PORT"
    printf 'export ARTEX_BIND=%q\n' "$BIND_ADDR"
    printf 'export ARTEX_HTTP_PORT=%q\n' "$HTTP_PORT"
    printf 'export ARTEX_PROXY_PORT=%q\n' "$PROXY_PORT"
    printf 'export ARTEX_CONFIG=%q\n' "$config_path"
    if [ -n "$DB_DSN" ]; then printf 'export ARTEX_PG_DSN=%q\n' "$DB_DSN"; fi
    if [ "$BUNDLE" = "full" ] && [ -f "$app/tools/zap/zap.sh" ]; then
      printf 'export ARTEX_ZAP_ENABLED=true\n'
      printf 'export ARTEX_ZAP_PATH=%q\n' "$app/tools/zap/zap.sh"
    else
      printf 'export ARTEX_ZAP_ENABLED=false\n'
    fi
  } > "$env_file"
  umask "$old_umask"
  chmod 600 "$env_file" 2>/dev/null || true
}
setup_env_file
printf '%s\n' "$VERSION" > "$INSTALL_HOME/.version"

if [ -n "$DB_DSN" ]; then
  info "使用 ARTEX_PG_DSN 指定的外部 PostgreSQL"
elif [ -f "$config_path" ]; then
  info "保留已有数据库配置 ${config_path}"
else
  [ -x "$pg_bin/initdb" ] || die "完整版缺少内置 PostgreSQL 二进制：${pg_bin}/initdb"
  export LD_LIBRARY_PATH="$pg_root/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export DYLD_LIBRARY_PATH="$pg_root/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
  export PATH="$pg_bin:$PATH"

  if [ ! -s "$pgdata/PG_VERSION" ]; then
    if [ -d "$pgdata" ] && [ -n "$(ls -A "$pgdata" 2>/dev/null || true)" ]; then
      die "检测到非空但未初始化的 ${pgdata}；请备份后清理，或复用已有 config.json/PG_DSN"
    fi
    mkdir -p "$pgdata"
    chmod 700 "$pgdata"
    password="$(od -An -N24 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || true)"
    if [ -z "$password" ]; then password="$(openssl rand -hex 24)"; fi
    [ -n "$password" ] || die "无法生成数据库随机密码"
    old_umask="$(umask)"; umask 077
    printf '%s\n' "$password" > "$tmp/pgpass"
    umask "$old_umask"
    info "初始化本地 PostgreSQL 数据目录（首次运行，约 10-30 秒）"
    "$pg_bin/initdb" -D "$pgdata" -U artex --auth-host=scram-sha-256 --auth-local=trust --encoding=UTF8 --pwfile="$tmp/pgpass" >/dev/null \
      || die "PostgreSQL initdb 失败；可查看 ${pgdata} 与系统日志"
    rm -f "$tmp/pgpass"
    old_umask="$(umask)"; umask 077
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
    chmod 600 "$config_path" 2>/dev/null || true
    ok "已生成本地数据库配置 ${config_path}（请勿公开此文件）"
  fi

  if ! "$pg_bin/pg_ctl" -D "$pgdata" status >/dev/null 2>&1; then
    info "启动内置 PostgreSQL（127.0.0.1:${DB_PORT}）"
    "$pg_bin/pg_ctl" -D "$pgdata" -l "$pg_log" -o "-h 127.0.0.1 -p ${DB_PORT}" -w -t 60 start >/dev/null \
      || die "PostgreSQL 启动失败；查看 ${pg_log}"
  fi
  ready=0
  for _ in $(seq 1 30); do
    if "$pg_bin/pg_isready" -h 127.0.0.1 -p "$DB_PORT" -U artex -d artex >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  [ "$ready" -eq 1 ] || die "PostgreSQL 未就绪；查看 ${pg_log}"
  ok "内置 PostgreSQL 已就绪（数据库 artex，仅监听 127.0.0.1:${DB_PORT}）"
fi
[ -f "$config_path" ] && export ARTEX_CONFIG="$config_path"
if [ -n "$DB_DSN" ]; then export ARTEX_PG_DSN="$DB_DSN"; fi

run_script="$INSTALL_HOME/run.sh"
{
  printf '%s\n' '#!/usr/bin/env bash' 'set -Eeuo pipefail'
  printf 'INSTALL_HOME=%q\n' "$INSTALL_HOME"
  printf 'source "$INSTALL_HOME/install.env"\n'
  printf 'cd "$INSTALL_HOME/app"\n'
  printf 'exec ./start.sh -addr %q -proxy %q -data "$INSTALL_HOME/data"\n' "${BIND_ADDR}:${HTTP_PORT}" "127.0.0.1:${PROXY_PORT}"
} > "$run_script"
chmod +x "$run_script"

if [ "$NO_START" = "1" ]; then
  ok "安装与配置完成（未启动）"
  printf '手动启动：%s\n' "$run_script"
  exit 0
fi
if [ "$FOREGROUND" = "1" ]; then
  info "前台启动 ARTEX-Pro（Ctrl-C 停止）"
  exec "$run_script"
fi

linux_service_started=0
if [ "$os" = "linux" ] && command -v systemctl >/dev/null 2>&1 && systemctl --user list-units >/dev/null 2>&1; then
  unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  unit_path="$unit_dir/artex-pro.service"
  mkdir -p "$unit_dir"
  cat > "$unit_path" <<UNIT
[Unit]
Description=ARTEX-Pro ${VERSION}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${app}
ExecStart=${run_script}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
UNIT
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  if [ "$NO_AUTOSTART" = "0" ]; then
    systemctl --user enable artex-pro.service >/dev/null 2>&1 || warn "未启用 systemd 开机自启"
    command -v loginctl >/dev/null 2>&1 && loginctl enable-linger "$USER" >/dev/null 2>&1 || true
  fi
  if systemctl --user restart artex-pro.service >/dev/null 2>&1; then
    linux_service_started=1
    ok "已通过 systemd 用户服务启动并配置自启动"
  fi
fi

mac_plist_loaded=0
if [ "$os" = "darwin" ] && [ "$linux_service_started" = "0" ] && command -v launchctl >/dev/null 2>&1; then
  plist_dir="$HOME/Library/LaunchAgents"
  plist="$plist_dir/com.artexpro.agent.plist"
  mkdir -p "$plist_dir"
  cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.artexpro.agent</string>
  <key>ProgramArguments</key><array><string>${run_script}</string></array>
  <key>WorkingDirectory</key><string>${app}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${log_path}</string>
  <key>StandardErrorPath</key><string>${log_path}</string>
</dict></plist>
PLIST
  launchctl bootout "gui/$(id -u)" "$plist" >/dev/null 2>&1 || true
  if launchctl bootstrap "gui/$(id -u)" "$plist" >/dev/null 2>&1; then
    mac_plist_loaded=1
    ok "已通过 launchd 启动并配置 macOS 登录自启动"
  else
    rm -f "$plist"
    warn "launchd 注册失败，改用后台进程启动（未配置登录自启）"
  fi
fi

if [ "$linux_service_started" = "0" ] && [ "$mac_plist_loaded" = "0" ]; then
  info "后台启动 ARTEX-Pro"
  nohup "$run_script" >>"$log_path" 2>&1 </dev/null &
  echo "$!" > "$pid_file"
  if [ "$os" = "linux" ] && [ "$NO_AUTOSTART" = "0" ]; then
    autostart_dir="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
    mkdir -p "$autostart_dir"
    cat > "$autostart_dir/artex-pro.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=ARTEX-Pro
Exec=${run_script}
X-GNOME-Autostart-enabled=true
Terminal=false
DESKTOP
  fi
fi

ready=0
for _ in $(seq 1 120); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${HTTP_PORT}/api/health" >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  warn "健康检查失败；ARTEX 日志："
  tail -n 50 "$log_path" >&2 2>/dev/null || true
  if [ -f "$pg_log" ]; then warn "PostgreSQL 日志："; tail -n 30 "$pg_log" >&2 || true; fi
  die "ARTEX-Pro 未能在预期时间内启动"
fi

ok "ARTEX-Pro ${VERSION} ${BUNDLE} 版已启动"
printf '  初始化管理员：http://127.0.0.1:%s/setup\n' "$HTTP_PORT"
printf '  访问地址：    http://127.0.0.1:%s\n' "$HTTP_PORT"
printf '  安装目录：    %s\n' "$INSTALL_HOME"
printf '  数据库：      %s\n' "$([ -n "$DB_DSN" ] && printf '外部 PostgreSQL' || printf '内置 PostgreSQL (127.0.0.1:%s)' "$DB_PORT")"
printf '  重启命令：    %s\n' "$run_script"
printf '  日志文件：    %s\n' "$log_path"
if [ "$BUNDLE" = "full" ]; then
  printf '  已内置：      ZAP + JRE + MCP、sqlmap、ffuf、nuclei、PostgreSQL\n'
fi
