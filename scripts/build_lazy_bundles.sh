#!/usr/bin/env bash
# 构建全平台懒人安装包（完整版 + 极简版）。在 Linux CI 上交叉打包，无需目标平台模拟。
# 用法：scripts/build_lazy_bundles.sh <version> <binary-dir> <output-dir>
# binary-dir 需包含 CI 上传的 pkg-<os>-<arch>/*.zip 或直接包含 artex-<version>-<os>-<arch>.zip。
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-$(tr -d '[:space:]' < "$ROOT/VERSION")}"
BIN_DIR="${2:-$ROOT/dist-binaries}"
OUT_DIR="${3:-$ROOT/dist-lazy}"
CACHE_DIR="${LAZY_BUNDLE_CACHE:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/artex-lazy-cache}"
WORK_DIR="${LAZY_BUNDLE_WORK:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/artex-lazy-work}"
ZAP_VERSION="2.17.0"
ZAP_SHA256="94c8f767b1c2e94f0db66b3ae56514d5e3f5a728ee1b6c798e0c8fe2d61fbff0"
ZAP_MCP_VERSION="0.4.0"
ZAP_MCP_SHA256="4aef855074cdc1e19bc40d281fa52d72d8f73a249d4cada73c0aab808f4d12c0"
ZAP_AUTOMATION_VERSION="0.59.0"
ZAP_AUTOMATION_SHA256="6cb28f527d1edfc5fcf7982c2632a91573d3b72fccb42a86ae200dd2b9bf3387"
ZAP_REPORTS_VERSION="0.44.0"
ZAP_REPORTS_SHA256="f9bba543d522bdaf57c6db9b2fe3b47cadc0eca1de84ccd6304df628ea63ba64"
ZAP_SPIDER_VERSION="0.20.0"
ZAP_SPIDER_SHA256="82acf7e307fdd4f46ac4d387656370ecad9c2ab940e1c81d9776768bacdedcd5"
FFUF_VERSION="2.3.0"
NUCLEI_VERSION="3.11.1"
NUCLEI_TEMPLATES_VERSION="10.5.4"
NUCLEI_TEMPLATES_SHA256="eafbbda9fa5a59451860076a32896487006d93d794ffb39300b70f2dd9bfde12"
SQLMAP_COMMIT="eca9ff2e134f66a69fa64b1715b9cfcf9a1164bc"
POSTGRES_VERSION="16.2.0"
PYTHON_VERSION="3.11.9"
PYTHON_UNIX_VERSION="3.12.16"
PYTHON_UNIX_RELEASE="20261215"

TARGETS=("linux-amd64" "linux-arm64" "darwin-amd64" "darwin-arm64" "windows-amd64")
if [ -n "${LAZY_BUNDLE_TARGETS:-}" ]; then
    # 本地冒烟构建可只选部分目标，例如 LAZY_BUNDLE_TARGETS="windows-amd64"。
    read -r -a TARGETS <<< "$LAZY_BUNDLE_TARGETS"
fi

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

for tool in curl tar unzip zip python3 sha256sum; do command -v "$tool" >/dev/null 2>&1 || die "构建机缺少 $tool"; done
mkdir -p "$OUT_DIR" "$CACHE_DIR" "$WORK_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
CACHE_DIR="$(cd "$CACHE_DIR" && pwd)"
WORK_DIR="$(cd "$WORK_DIR" && pwd)"

download() {
    local url="$1" file="$2"
    if [ -s "$file" ]; then return 0; fi
    mkdir -p "$(dirname "$file")"
    curl -fL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 20 --max-time 1800 -o "$file.part" "$url" || die "下载失败：$url"
    mv "$file.part" "$file"
}

normalize_bat() {
    local file="$1"
    sed 's/\r$//' "$file" | awk '{ print $0 "\r" }' > "$file.tmp"
    mv "$file.tmp" "$file"
}

verify_sha() {
    local file="$1" expected="$2" actual
    actual="$(sha256sum "$file" | awk '{print tolower($1)}')"
    [ "$actual" = "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" ] || die "SHA-256 不匹配：$file（期望 $expected，实际 $actual）"
}

verify_manifest() {
    local file="$1" manifest="$2" name expected
    name="$(basename "$file")"
    expected="$(awk -v name="$name" '{n=$2; sub(/^\*/, "", n)} n == name {print tolower($1); exit}' "$manifest")"
    [ -n "$expected" ] || die "校验清单中未找到 ${name}"
    verify_sha "$file" "$expected"
}

# ---------- 共享下载缓存 ----------
info "准备固定版本工具归档"
ZAP_ZIP="$CACHE_DIR/ZAP_${ZAP_VERSION}_Crossplatform.zip"
download "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Crossplatform.zip" "$ZAP_ZIP"
verify_sha "$ZAP_ZIP" "$ZAP_SHA256"
ZAP_MCP_ZAP="$CACHE_DIR/mcp-alpha-${ZAP_MCP_VERSION}.zap"
download "https://github.com/zaproxy/zap-extensions/releases/download/mcp-v${ZAP_MCP_VERSION}/mcp-alpha-${ZAP_MCP_VERSION}.zap" "$ZAP_MCP_ZAP"
[ -s "$ZAP_MCP_ZAP" ] || die "ZAP MCP 插件下载为空"
verify_sha "$ZAP_MCP_ZAP" "$ZAP_MCP_SHA256"
ZAP_AUTOMATION_ZAP="$CACHE_DIR/automation-beta-${ZAP_AUTOMATION_VERSION}.zap"
download "https://github.com/zaproxy/zap-extensions/releases/download/automation-v${ZAP_AUTOMATION_VERSION}/automation-beta-${ZAP_AUTOMATION_VERSION}.zap" "$ZAP_AUTOMATION_ZAP"
verify_sha "$ZAP_AUTOMATION_ZAP" "$ZAP_AUTOMATION_SHA256"
ZAP_REPORTS_ZAP="$CACHE_DIR/reports-release-${ZAP_REPORTS_VERSION}.zap"
download "https://github.com/zaproxy/zap-extensions/releases/download/reports-v${ZAP_REPORTS_VERSION}/reports-release-${ZAP_REPORTS_VERSION}.zap" "$ZAP_REPORTS_ZAP"
verify_sha "$ZAP_REPORTS_ZAP" "$ZAP_REPORTS_SHA256"
ZAP_SPIDER_ZAP="$CACHE_DIR/spider-release-${ZAP_SPIDER_VERSION}.zap"
download "https://github.com/zaproxy/zap-extensions/releases/download/spider-v${ZAP_SPIDER_VERSION}/spider-release-${ZAP_SPIDER_VERSION}.zap" "$ZAP_SPIDER_ZAP"
verify_sha "$ZAP_SPIDER_ZAP" "$ZAP_SPIDER_SHA256"

FFUF_SUM="$CACHE_DIR/ffuf_${FFUF_VERSION}_checksums.txt"
download "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_checksums.txt" "$FFUF_SUM"
NUCLEI_SUM="$CACHE_DIR/nuclei_${NUCLEI_VERSION}_checksums.txt"
download "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" "$NUCLEI_SUM"
NUCLEI_TEMPLATES_ZIP="$CACHE_DIR/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.zip"
download "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.zip" "$NUCLEI_TEMPLATES_ZIP"
verify_sha "$NUCLEI_TEMPLATES_ZIP" "$NUCLEI_TEMPLATES_SHA256"
SQLMAP_TGZ="$CACHE_DIR/sqlmap-${SQLMAP_COMMIT}.tar.gz"
download "https://github.com/sqlmapproject/sqlmap/archive/${SQLMAP_COMMIT}.tar.gz" "$SQLMAP_TGZ"
PYTHON_WIN_ZIP="$CACHE_DIR/python-${PYTHON_VERSION}-embed-amd64.zip"
download "https://www.python.org/ftp/python/${PYTHON_VERSION}/python-${PYTHON_VERSION}-embed-amd64.zip" "$PYTHON_WIN_ZIP"

python_unix_download() {
    local os="$1" arch="$2" target sha file url
    case "$os-$arch" in
        linux-amd64) target="x86_64-unknown-linux-gnu"; sha="482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad" ;;
        linux-arm64) target="aarch64-unknown-linux-gnu"; sha="377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20" ;;
        darwin-amd64) target="x86_64-apple-darwin"; sha="c6383b7e07bfda82bde259e716b1a66b57e794601bc883c4a60a14d5685fa995" ;;
        darwin-arm64) target="aarch64-apple-darwin"; sha="608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255" ;;
        *) die "缺少 Python 便携包校验值：${os}/${arch}" ;;
    esac
    file="$CACHE_DIR/python-${PYTHON_UNIX_VERSION}-${os}-${arch}.tar.gz"
    url="https://github.com/astral-sh/python-build-standalone/releases/download/${PYTHON_UNIX_RELEASE}/cpython-${PYTHON_UNIX_VERSION}%2B${PYTHON_UNIX_RELEASE}-${target}-install_only_stripped.tar.gz"
    download "$url" "$file"
    verify_sha "$file" "$sha"
    printf '%s\n' "$file"
}

jre_cache_name() { printf 'jre-%s-%s' "$1" "$2"; }
jre_download() {
    local os="$1" arch="$2" api_arch dest json link name sha
    # Adoptium 使用 macOS 渠道名 mac；值 darwin 只用于本项目内部目标名。
    case "$os" in
        windows) api_os="windows" ;;
        darwin) api_os="mac" ;;
        *) api_os="$os" ;;
    esac
    case "$arch" in amd64) api_arch="x64" ;; arm64) api_arch="aarch64" ;; esac
    dest="$CACHE_DIR/$(jre_cache_name "$os" "$arch").archive"
    json="$CACHE_DIR/$(jre_cache_name "$os" "$arch").json"
    if [ -s "$dest" ] && [ -s "$json" ]; then
        local cached_sha
        cached_sha="$(python3 - "$json" <<'PY2'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))[0]["binary"]["package"]["checksum"])
PY2
)"
        verify_sha "$dest" "$cached_sha"
        return 0
    fi
    download "https://api.adoptium.net/v3/assets/latest/17/hotspot?architecture=${api_arch}&image_type=jre&os=${api_os}&vendor=eclipse" "$json"
    local parsed
    parsed="$(python3 - "$json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
if not data:
    raise SystemExit("Adoptium 未返回 JRE 资产")
p = data[0]["binary"]["package"]
print(p["link"])
print(p["checksum"])
print(p["name"])
PY
)"
    link="$(printf '%s\n' "$parsed" | sed -n '1p')"
    sha="$(printf '%s\n' "$parsed" | sed -n '2p')"
    name="$(printf '%s\n' "$parsed" | sed -n '3p')"
    info "下载 Adoptium JRE 17（${os}/${arch}）：${name}"
    download "$link" "$dest"
    verify_sha "$dest" "$sha"
}

jre_archive() {
    local os="$1" arch="$2"
    jre_download "$os" "$arch"
    local json="$CACHE_DIR/$(jre_cache_name "$os" "$arch").json"
    python3 - "$json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))[0]["binary"]["package"]
print(p["name"])
PY
}

ffuf_asset_name() {
    local os="$1" arch="$2"
    case "$os" in
        windows) printf 'ffuf_%s_windows_%s.zip' "$FFUF_VERSION" "$arch" ;;
        linux) printf 'ffuf_%s_linux_%s.tar.gz' "$FFUF_VERSION" "$arch" ;;
        darwin) printf 'ffuf_%s_macOS_%s.tar.gz' "$FFUF_VERSION" "$arch" ;;
    esac
}
nuclei_asset_name() {
    local os="$1" arch="$2"
    case "$os" in
        windows) printf 'nuclei_%s_windows_%s.zip' "$NUCLEI_VERSION" "$arch" ;;
        linux) printf 'nuclei_%s_linux_%s.zip' "$NUCLEI_VERSION" "$arch" ;;
        darwin) printf 'nuclei_%s_macOS_%s.zip' "$NUCLEI_VERSION" "$arch" ;;
    esac
}
pg_platform() {
    local os="$1" arch="$2" pgarch
    case "$arch" in amd64) pgarch="amd64" ;; arm64) case "$os" in darwin) pgarch="arm64v8" ;; *) pgarch="arm64v8" ;; esac ;; esac
    printf '%s-%s' "$os" "$pgarch"
}
pg_artifact_name() {
    printf 'embedded-postgres-binaries-%s-%s.jar' "$(pg_platform "$1" "$2")" "$POSTGRES_VERSION"
}

find_binary_zip() {
    local os_arch="$1" candidate
    candidate="$BIN_DIR/$os_arch/artex-${VERSION}-${os_arch}.zip"
    if [ -f "$candidate" ]; then printf '%s\n' "$candidate"; return; fi
    candidate="$BIN_DIR/artex-${VERSION}-${os_arch}.zip"
    if [ -f "$candidate" ]; then printf '%s\n' "$candidate"; return; fi
    candidate="$(find "$BIN_DIR" -type f -name "artex-${VERSION}-${os_arch}.zip" -print -quit 2>/dev/null || true)"
    [ -n "$candidate" ] || die "找不到预编译二进制包：artex-${VERSION}-${os_arch}.zip（查找目录 $BIN_DIR）"
    printf '%s\n' "$candidate"
}

info "校验前置二进制齐全"
for target in "${TARGETS[@]}"; do find_binary_zip "$target" >/dev/null; done

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"

# 模板只解压一次，再复制进各个目标平台的完整包。
info "解压 nuclei-templates ${NUCLEI_TEMPLATES_VERSION}"
nuclei_templates_tmp="$WORK_DIR/nuclei-templates-archive"
mkdir -p "$nuclei_templates_tmp"
unzip -q "$NUCLEI_TEMPLATES_ZIP" -d "$nuclei_templates_tmp"
nuclei_templates_src="$nuclei_templates_tmp"
if [ ! -d "$nuclei_templates_src/http" ]; then
    nuclei_templates_src="$(find "$nuclei_templates_tmp" -mindepth 1 -maxdepth 2 -type d -name http -print -quit)"
    [ -n "$nuclei_templates_src" ] || die "nuclei-templates 归档中未找到 http 模板目录"
    nuclei_templates_src="$(dirname "$nuclei_templates_src")"
fi

for target in "${TARGETS[@]}"; do
    os="${target%-*}"; arch="${target#*-}"
    info "打包 ${VERSION} ${os}/${arch}"
    work="$WORK_DIR/$target"
    root="$work/artex"
    mkdir -p "$root/tools"
    bin_zip="$(find_binary_zip "$target")"
    extract_bin="$WORK_DIR/bin-$target"
    rm -rf "$extract_bin"; mkdir -p "$extract_bin"
    unzip -q "$bin_zip" -d "$extract_bin"
    if [ "$os" = "windows" ]; then bin_exe="$(find "$extract_bin" -type f -name 'artex.exe' -print -quit)"; else bin_exe="$(find "$extract_bin" -type f -name 'artex' -print -quit)"; fi
    [ -n "$bin_exe" ] || die "二进制包中未找到 artex：$bin_zip"
    cp "$bin_exe" "$root/$(basename "$bin_exe")"
    chmod +x "$root"/artex* 2>/dev/null || true
    cp "$ROOT/VERSION" "$root/VERSION"
    if [ -f "$ROOT/THIRD_PARTY_NOTICES.md" ]; then cp "$ROOT/THIRD_PARTY_NOTICES.md" "$root/THIRD_PARTY_NOTICES.md"; fi
    if [ "$os" = "windows" ]; then cp "$ROOT/start.bat" "$root/start.bat"; normalize_bat "$root/start.bat"; else cp "$ROOT/start.sh" "$root/start.sh"; chmod +x "$root/start.sh"; fi

    # ---------- ZAP（官方跨平台归档）+ MCP ----------
    zap_tmp="$WORK_DIR/zap-extract"
    if [ ! -d "$zap_tmp" ]; then
        mkdir -p "$zap_tmp"
        unzip -q "$ZAP_ZIP" -d "$zap_tmp"
    fi
    zap_source="$(dirname "$(find "$zap_tmp" -type f -name zap.sh -print -quit)")"
    [ -f "$zap_source/zap.sh" ] || die "ZAP 归档缺少 zap.sh"
    mkdir -p "$root/tools/zap/plugin"
    cp -a "$zap_source/." "$root/tools/zap/"
    # ZAP 2.17.0 自带旧版 automation/reports/spider，无法满足 MCP 0.4.0 的依赖。
    rm -f "$root/tools/zap/plugin/automation-"*.zap "$root/tools/zap/plugin/reports-"*.zap "$root/tools/zap/plugin/spider-"*.zap
    cp "$ZAP_AUTOMATION_ZAP" "$root/tools/zap/plugin/"
    cp "$ZAP_REPORTS_ZAP" "$root/tools/zap/plugin/"
    cp "$ZAP_SPIDER_ZAP" "$root/tools/zap/plugin/"
    cp "$ZAP_MCP_ZAP" "$root/tools/zap/plugin/mcp-alpha-${ZAP_MCP_VERSION}.zap"
    chmod +x "$root/tools/zap/zap.sh" 2>/dev/null || true

    # ---------- 便携 JRE 17 ----------
    jre_tmp="$WORK_DIR/jre-$target"
    mkdir -p "$jre_tmp" "$root/tools/jre"
    jre_file="$CACHE_DIR/$(jre_cache_name "$os" "$arch").archive"
    jre_name="$(jre_archive "$os" "$arch")"
    case "$jre_name" in
        *.zip) unzip -q "$jre_file" -d "$jre_tmp"; cp -a "$jre_tmp"/*/. "$root/tools/jre/" ;;
        *.tar.gz)
            tar -xzf "$jre_file" -C "$jre_tmp" --strip-components=1
            jre_src="$jre_tmp"
            # macOS 的 Temurin 归档保留 Contents/Home 包层次；统一提升为 tools/jre/{bin,lib}。
            if [ -f "$jre_tmp/Contents/Home/bin/java" ]; then jre_src="$jre_tmp/Contents/Home"; fi
            cp -a "$jre_src/." "$root/tools/jre/"
            ;;
        *) die "未知 JRE 归档格式：$jre_name" ;;
    esac
    if [ "$os" = "windows" ]; then jre_bin="$root/tools/jre/bin/java.exe"; else jre_bin="$root/tools/jre/bin/java"; fi
    [ -f "$jre_bin" ] || die "JRE 解压后缺少 ${jre_bin#$root/}"

    # ---------- ffuf ----------
    ffuf_name="$(ffuf_asset_name "$os" "$arch")"
    ffuf_file="$CACHE_DIR/$ffuf_name"
    download "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/${ffuf_name}" "$ffuf_file"
    verify_manifest "$ffuf_file" "$FFUF_SUM"
    ffuf_tmp="$WORK_DIR/ffuf-$target"
    rm -rf "$ffuf_tmp"; mkdir -p "$ffuf_tmp" "$root/tools/ffuf"
    case "$ffuf_file" in *.zip) unzip -q "$ffuf_file" -d "$ffuf_tmp" ;; *.tar.gz) tar -xzf "$ffuf_file" -C "$ffuf_tmp" ;; esac
    if [ "$os" = "windows" ]; then ffuf_bin="$(find "$ffuf_tmp" -type f -name 'ffuf.exe' -print -quit)"; else ffuf_bin="$(find "$ffuf_tmp" -type f -name 'ffuf' -print -quit)"; fi
    [ -n "$ffuf_bin" ] || die "ffuf 归档缺少可执行文件：$ffuf_file"
    cp "$ffuf_bin" "$root/tools/ffuf/$(basename "$ffuf_bin")"
    [ "$os" != "windows" ] && chmod +x "$root/tools/ffuf/ffuf"

    # ---------- nuclei ----------
    nuclei_name="$(nuclei_asset_name "$os" "$arch")"
    nuclei_file="$CACHE_DIR/$nuclei_name"
    download "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${nuclei_name}" "$nuclei_file"
    verify_manifest "$nuclei_file" "$NUCLEI_SUM"
    nuclei_tmp="$WORK_DIR/nuclei-$target"
    rm -rf "$nuclei_tmp"; mkdir -p "$nuclei_tmp" "$root/tools/nuclei"
    unzip -q "$nuclei_file" -d "$nuclei_tmp"
    if [ "$os" = "windows" ]; then nuclei_bin="$(find "$nuclei_tmp" -type f -name 'nuclei.exe' -print -quit)"; else nuclei_bin="$(find "$nuclei_tmp" -type f -name 'nuclei' -print -quit)"; fi
    [ -n "$nuclei_bin" ] || die "nuclei 归档缺少可执行文件：$nuclei_file"
    mkdir -p "$root/tools/nuclei/nuclei-templates"
    cp -a "$nuclei_templates_src/." "$root/tools/nuclei/nuclei-templates/"
    if [ "$os" = "windows" ]; then
        mv "$nuclei_bin" "$root/tools/nuclei/nuclei-bin.exe"
        cat > "$root/tools/nuclei/nuclei.bat" <<'BAT'
@echo off
"%~dp0nuclei-bin.exe" -duc -t "%~dp0nuclei-templates" %*
BAT
        normalize_bat "$root/tools/nuclei/nuclei.bat"
    else
        mv "$nuclei_bin" "$root/tools/nuclei/nuclei-bin"
        chmod +x "$root/tools/nuclei/nuclei-bin"
        cat > "$root/tools/nuclei/nuclei" <<'SH'
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$SCRIPT_DIR/nuclei-bin" -duc -t "$SCRIPT_DIR/nuclei-templates" "$@"
SH
        chmod +x "$root/tools/nuclei/nuclei"
    fi

    # ---------- sqlmap ----------
    mkdir -p "$root/tools/sqlmap"
    tar -xzf "$SQLMAP_TGZ" -C "$root/tools/sqlmap" --strip-components=1
    [ -f "$root/tools/sqlmap/sqlmap.py" ] || die "sqlmap 归档缺少 sqlmap.py"
    # Windows 便携嵌入式 Python 启用隔离模式，不自动把脚本目录加入 sys.path。
    python3 - "$root/tools/sqlmap" <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
marker = "sys.dont_write_bytecode = True\n"
for name, indent in (("sqlmap.py", "    "), ("sqlmapapi.py", "")):
    path = root / name
    source = path.read_text(encoding="utf-8")
    if "便携嵌入式解释器不会自动加入脚本目录" in source:
        continue
    if marker not in source:
        raise SystemExit(f"找不到 sqlmap 路径补丁锚点：{path}")
    portable = marker + "\n" + indent + "# 便携嵌入式解释器不会自动加入脚本目录。\n" + indent + "import os\n" + indent + "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
    path.write_text(source.replace(marker, portable, 1), encoding="utf-8", newline="\n")
PY
    if [ "$os" = "windows" ]; then
        cat > "$root/tools/sqlmap/sqlmap.bat" <<'BAT'
@echo off
setlocal
set "SQLMAP_PY=%~dp0sqlmap.py"
if exist "%~dp0..\python\python.exe" (
  "%~dp0..\python\python.exe" "%SQLMAP_PY%" %*
) else (
  python "%SQLMAP_PY%" %*
)
BAT
        normalize_bat "$root/tools/sqlmap/sqlmap.bat"
        # Windows 可执行工具目录也在 PATH 中；同时提供无扩展名副本的 cmd 启动逻辑。
        python_tmp="$WORK_DIR/python-$target"
        rm -rf "$python_tmp"; mkdir -p "$python_tmp" "$root/tools/python"
        unzip -q "$PYTHON_WIN_ZIP" -d "$python_tmp"
        cp -a "$python_tmp/." "$root/tools/python/"
        # ARTEX 自定义工具优先探测 python3，复制同目录可执行文件使内置解释器先被命中。
        cp "$root/tools/python/python.exe" "$root/tools/python/python3.exe"
    else
    cat > "$root/tools/sqlmap/sqlmap" <<'SH'
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$SCRIPT_DIR/../python/bin/python3" ]; then
    PY="$SCRIPT_DIR/../python/bin/python3"
else
    PY=python3
fi
exec "$PY" "$SCRIPT_DIR/sqlmap.py" "$@"
SH
        chmod +x "$root/tools/sqlmap/sqlmap" "$root/tools/sqlmap/sqlmap.py"
        python_tmp="$WORK_DIR/python-$target"
        python_file="$(python_unix_download "$os" "$arch")"
        rm -rf "$python_tmp"; mkdir -p "$python_tmp" "$root/tools/python"
        tar -xzf "$python_file" -C "$python_tmp" --strip-components=1
        cp -a "$python_tmp/." "$root/tools/python/"
        chmod +x "$root/tools/python/bin/"* 2>/dev/null || true
        [ -x "$root/tools/python/bin/python3" ] || die "Python 便携包缺少 bin/python3：${target}"
    fi

    # ---------- 便携 PostgreSQL 16 ----------
    pg_artifact="$(pg_artifact_name "$os" "$arch")"
    pg_jar="$CACHE_DIR/$pg_artifact"
    pg_group="$(pg_platform "$os" "$arch")"
    download "https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-${pg_group}/${POSTGRES_VERSION}/${pg_artifact}" "$pg_jar"
    pg_tmp="$WORK_DIR/pg-$target"
    rm -rf "$pg_tmp"; mkdir -p "$pg_tmp/jar" "$root/tools/postgres"
    unzip -q "$pg_jar" '*.txz' -d "$pg_tmp/jar"
    pg_txz="$(find "$pg_tmp/jar" -type f -name '*.txz' -print -quit)"
    [ -n "$pg_txz" ] || die "PostgreSQL jar 中未找到 .txz：$pg_jar"
    tar -xf "$pg_txz" -C "$root/tools/postgres"
    if [ "$os" = "windows" ]; then pg_ctl_bin="$root/tools/postgres/bin/pg_ctl.exe"; else pg_ctl_bin="$root/tools/postgres/bin/pg_ctl"; chmod +x "$root/tools/postgres/bin/"*; fi
    [ -f "$pg_ctl_bin" ] || die "PostgreSQL 解压后缺少 pg_ctl：$target"

    cat > "$root/tools/VERSIONS.txt" <<MANIFEST
ARTEX-Pro ${VERSION}
ZAP ${ZAP_VERSION} + JRE 17 (Adoptium) + MCP ${ZAP_MCP_VERSION}
ffuf ${FFUF_VERSION}
nuclei ${NUCLEI_VERSION} + nuclei-templates ${NUCLEI_TEMPLATES_VERSION}
sqlmap ${SQLMAP_COMMIT}
PostgreSQL ${POSTGRES_VERSION} (Zonky portable build)
Python ${PYTHON_UNIX_VERSION} standalone (Linux/macOS) / ${PYTHON_VERSION} embedded (Windows)
MANIFEST

    # ---------- 完整版归档 ----------
    if [ "$os" = "windows" ]; then
        full="$OUT_DIR/artex-pro-${VERSION}-full-windows-${arch}.zip"
        rm -f "$full"
        (cd "$work" && zip -q -r -1 "$full" artex)
    else
        full="$OUT_DIR/artex-pro-${VERSION}-full-${os}-${arch}.tar.gz"
        rm -f "$full"
        tar -czf "$full" -C "$work" artex
    fi
    ok "完整版：$(basename "$full")（$(du -h "$full" | awk '{print $1}')）"

    # ---------- 极简版归档 ----------
    lite_work="$WORK_DIR/lite-$target"
    rm -rf "$lite_work"; mkdir -p "$lite_work/artex"
    cp "$root/$(basename "$bin_exe")" "$lite_work/artex/$(basename "$bin_exe")"
    cp "$ROOT/VERSION" "$lite_work/artex/VERSION"
    if [ "$os" = "windows" ]; then cp "$ROOT/start.bat" "$lite_work/artex/start.bat"; normalize_bat "$lite_work/artex/start.bat"; else cp "$ROOT/start.sh" "$lite_work/artex/start.sh"; chmod +x "$lite_work/artex/start.sh"; fi
    if [ "$os" = "windows" ]; then
        lite="$OUT_DIR/artex-pro-${VERSION}-lite-windows-${arch}.zip"
        rm -f "$lite"; (cd "$lite_work" && zip -q -r -1 "$lite" artex)
    else
        lite="$OUT_DIR/artex-pro-${VERSION}-lite-${os}-${arch}.tar.gz"
        rm -f "$lite"; tar -czf "$lite" -C "$lite_work" artex
    fi
    ok "极简版：$(basename "$lite")"
done

info "生成安装包校验清单"
(cd "$OUT_DIR" && find . -maxdepth 1 -type f \( -name "artex-pro-${VERSION}-*.tar.gz" -o -name "artex-pro-${VERSION}-*.zip" \) -printf '%f\n' | sort | xargs -r sha256sum > "SHA256SUMS-lazy")
cp "$OUT_DIR/SHA256SUMS-lazy" "$OUT_DIR/SHA256SUMS"
rm -f "$OUT_DIR/SHA256SUMS-lazy"
ok "全部懒人包已生成：$OUT_DIR"
ls -lh "$OUT_DIR"
