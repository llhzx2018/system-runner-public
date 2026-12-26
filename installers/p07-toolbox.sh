#!/usr/bin/env bash
set -Eeuo pipefail

# P07 V0.1.0 final public distribution readback marker.
# 公共版本保持简短稳定；内部构建身份仅用于精确校验和工程追溯。
VERSION="V0.1.0"
BUILD_ID="0.1.0-five-module-ux-20261118"

VF_NODE_PUBLIC="V0.1.0"
VF_NODE_EXPECTED="0.1.0-ux3"
# Legacy M01 installer URL is retained for text/older regression compatibility,
# but is NEVER executed by this independently upgradable Toolbox route.
VF_NODE_INSTALLER="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/main/installers/vf-node.sh"
P07_FIVE_UX_RELEASE="p07-all-ux-v0.1.0-20261118"
P07_THREE_ROUTE_REF="146ecd4a4f8e949d67fb3f8f3efa458df00a8ce5"
P07_THREE_ROUTE_BLOB="d22f69fe439283d72a5175f058be36e8e2a7d3b1"
P07_THREE_ROUTE_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/${P07_THREE_ROUTE_REF}/installers/p07-three-ux-owner-route.py"
P07_THREE_INSTALLER_REF="cadbe0b84b9d39a70df7f6863ef6967449f90886"
P07_THREE_INSTALLER_GIT_BLOB="9fc4ecfab8bca665ccde238f0e40631657205f82"
P07_THREE_INSTALLER_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/${P07_THREE_INSTALLER_REF}/installers/p07-three-ux-atomic.py"
P07_THREE_ASSET_BASE="https://github.com/llhzx2018/core-free-runner-public/releases/download/${P07_FIVE_UX_RELEASE}"
P07_M01_ZIP="P07-M01-0.1.0-ux3.zip"
P07_M01_ZIP_SHA256="13e79e7c7a4f1170c74da24e783804c3c2bda06fe6c46b768497694e826b3ed7"
P07_M01_META_SHA256="b52b2d17095bc9e84567319a71fa19a8822bd6bb696bac3dfccd85d80923d6ab"
P07_M02_RELEASE="p07-m02-v2.1.1-ux4-20261128"
P07_M02_ROUTE_REF="033c289d652e26e4908cc89b0d14ca7c538bc3d8"
P07_M02_ROUTE_BLOB="a610db186403eebfdb27eaf1ab72948357417fe0"
P07_M02_ROUTE_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/${P07_M02_ROUTE_REF}/installers/p07-m02-ux4-owner-route.py"
P07_M02_ZIP="P07-M02-2.1.1-ux4.zip"
P07_M02_ZIP_SHA256="1cae35bf31f119ae1ad891df4846503bbea45745ad8ac55678b666a35aaa35ad"
P07_M02_META_SHA256="1663d325fc2781c949d81c95ea84ef14ba31d23c37cd1c7d3674bc8f15bef92a"
P07_M02_UX3_META_SHA256="0c4d646c59b7aa1e8ad23ac37e1c2139b4f29692b446926e5728d94ca079387a"
P07_M04_ZIP="P07-M04-0.1.0-ux5.zip"
P07_M04_ZIP_SHA256="2ff45c263f930e258a3c323b6c009e0973531d3f90a2e432a66aed704c9baa7d"
P07_M04_META_SHA256="370385aab38b4b8f4c069e40ed59fa8d5c6454d65c7982925d0fb123404eb0d7"
M01_ROOT="/opt/vfops-modules/m01"
M01_RUNTIME="$M01_ROOT/current/vf-node.sh"
M01_INSTALLER_URL="$P07_THREE_INSTALLER_URL"
M01_INSTALLER_BLOB="$P07_THREE_INSTALLER_GIT_BLOB"
M01_MANIFEST_SHA256="33a6b63f19ba3a40332a405200df320696bb7fd37e2395cac8d2513475e46934"
# Historical official source identity stays pinned after a future M01 release.
M01_BOOTSTRAP_BUILD="0.1.0-rc13"
M01_BOOTSTRAP_MANIFEST_SHA256="1ca3dc95a5cc6e5aa35c9b7ead415d3b6ea6c6eb9e8307a76310d146ab53c47f"
M01_PREVIOUS_BUILD="0.1.0-ux2"
M01_LEGACY1_BUILD="0.1.0-ux1"
M01_LEGACY1_MANIFEST_SHA256="56c93541c7fa8386b12769573bd69413a51e3da9f5f4e277a4649e61bbc6cd3d"
M01_PREVIOUS_MANIFEST_SHA256="1f66f642769848e5be0c9a25ccb58a60e97e40fe2eb58a088233a5c129f1cb90"
M01_TARGET_MANIFEST_SHA256="$M01_MANIFEST_SHA256"


VPS_AUDIT_PUBLIC="V2.1.1"
VPS_AUDIT_EXPECTED="V2.1.1"
VPS_AUDIT_BUILD_EXPECTED="2.1.1-ux4"
VPS_AUDIT_URL="https://github.com/llhzx2018/core-free-runner-public/releases/download/$P07_M02_RELEASE/$P07_M02_ZIP"
VPS_AUDIT_SHA256="1cae35bf31f119ae1ad891df4846503bbea45745ad8ac55678b666a35aaa35ad"
VPS_AUDIT_PREVIOUS_BUILD="2.1.1-ux2"
VPS_AUDIT_LEGACY1_BUILD="2.1.1-ux1"
VPS_AUDIT_LEGACY1_SHA256="7b083e4cf105d40b04b4cbe898fb6b9e1bb7f1ef3385bc1d20829796f6852013"
VPS_AUDIT_PREVIOUS_SHA256="18a7a7dc401772fda7344845b952bc307a46f05443d086ec5e38a1954308587d"
VPS_AUDIT_BOOTSTRAP_BUILD="2.1.0-rc7-field"
VPS_AUDIT_BOOTSTRAP_SHA256="d1846e751bba5c860c623e3db26641908e27ca43b39cf37016758853b65a952d"
M02_ROOT="/opt/vfops-modules/m02"  # 独立 VPS 验机版本；不写入 M01/M03/M04/M05

VF_SERVER_OPS_PUBLIC="V0.1.0"
VF_SERVER_OPS_EXPECTED="VF Server Ops 0.1.0"
VF_SERVER_OPS_BUILD_EXPECTED="0.1.0-release146"
VF_SERVER_OPS_INSTALLER_REF="main"
VF_SERVER_OPS_INSTALLER_BLOB="e046c3eebed700a7d423f31cba096ea4f5460c9c"
# Exact stable P07-M03 runtime manifest; reject a self-edited manifest before execution.
VF_SERVER_OPS_MANIFEST_BLOB="78caa4b85edc5441039483117e3f9660cf6e3af6"
VF_SERVER_OPS_INSTALLER="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/${VF_SERVER_OPS_INSTALLER_REF}/installers/p07-m03-release146-atomic.sh"
M03_OFFICIAL145_BUILD="0.1.0-release145"
M03_OFFICIAL145_MANIFEST_BLOB="db2eb38ef136af4a7d140a3753ff4592b9b64c9f"
M03_OFFICIAL144_BUILD="0.1.0-release144"
M03_OFFICIAL144_MANIFEST_BLOB="5dd59de44fa024add3e6317b6dc8617fb92df91f"
M03_OFFICIAL142_BUILD="0.1.0-release142"
M03_OFFICIAL142_MANIFEST_BLOB="cc3d90839bf71ea9139f5fc0d1c6cb12403b58e0"
M03_OFFICIAL141_BUILD="0.1.0-release141"
M03_OFFICIAL141_MANIFEST_BLOB="6a3a949064ffb8fe1df56e7bc555173b5ca9cf3b"
M03_OFFICIAL140_BUILD="0.1.0-release140"
M03_OFFICIAL140_MANIFEST_BLOB="239bd543e4f64449ca498c1d67ccb7471abbee66"
M03_PREVIOUS_BUILD="0.1.0-release139"
M03_LEGACY138_BUILD="0.1.0-release138"
M03_LEGACY138_MANIFEST_BLOB="2c6ccd51b7e73d3d9db1ec6d37beaa6ce1cdff73"
M03_PREVIOUS_MANIFEST_BLOB="efdfff0b4348b334bbbc2da26d40280338fc7868"
M03_LEGACY137_BUILD="0.1.0-release137"
M03_LEGACY137_MANIFEST_BLOB="fc94d7c573a0437517726de22c4ac6ff33e582e7"
M03_BOOTSTRAP_BUILD="0.1.0-release136"
M03_BOOTSTRAP_MANIFEST_BLOB="59153685ef834114e01e0330c78ae174a042c1fa"
M03_LEGACY135_BUILD="0.1.0-release135"
M03_LEGACY135_MANIFEST_BLOB="f57e114e0ef23f73a1ec12ba864d8f2e67a5bd30"
M03_LEGACY115_BUILD="0.1.0-release115"
M03_LEGACY115_MANIFEST_BLOB="4acbaca22aac0da681b34376e2cc86d876593181"
# This is explicitly NOT the stable M03 pin. Owner must choose option 2
# inside module 3 and confirm. The trial uses its own root/executable.
M03_OWNER_TRIAL_BUILD="0.1.0-release147-rc4"
M03_OWNER_TRIAL_PREVIOUS_BUILD="0.1.0-release147-rc3"
M03_OWNER_TRIAL_PREVIOUS_MANIFEST_BLOB="06c79cf8595de625cc84d6a849d9e88fe01c4520"
M03_OWNER_TRIAL_MANIFEST_BLOB="3ab5b43f6f9e3431872f96bbfbffc83733f5b6a4"
M03_OWNER_TRIAL_INSTALLER_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/main/installers/p07-m03-ownertrial147rc4-atomic.sh"
M03_OWNER_TRIAL_INSTALLER_BLOB="688f83adbfed530583644f9e5ad2ae32f20fa483"
M03_OWNER_TRIAL_ROOT="/opt/vf-server-ops-ownertrial147rc3"
M03_OWNER_TRIAL_BIN="/usr/local/bin/vfops-rc147rc3"
M03_ROLLBACK_INSTALLER_REF="main"
M03_ROLLBACK_INSTALLER_BLOB="48fca0b7ac6fa3358912ef1f3a146d37a20b99c2"
M03_ROLLBACK_INSTALLER_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/${M03_ROLLBACK_INSTALLER_REF}/installers/p07-m03-restore-previous.sh"


SYSTEM_CARE_PUBLIC="V0.1.0"
SYSTEM_CARE_EXPECTED="0.1.0-rc82"
SYSTEM_CARE_INSTALLER="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/main/installers/p07-system-care.sh"
# P07-M04 服务器维护与安全 independent UX3 repaired menu; verified legacy UX2 accepted.
M04_BUILD_EXPECTED="0.1.0-ux5"
M04_INSTALLER_URL="$P07_THREE_INSTALLER_URL"
M04_INSTALLER_BLOB="$P07_THREE_INSTALLER_GIT_BLOB"
M04_UI_BLOB="941015d647929b69449d047cff7c78724915d3f4"
M04_BOOTSTRAP_BUILD="0.1.0-rc83"
M04_BOOTSTRAP_UI_BLOB="f140f1158351f9dce2e9f9159611af57047424b1"
M04_BOOTSTRAP_MANIFEST_BLOB="f82c9e42297c45a54ec6dc2fc4d705cad316dfce"
M04_TARGET_MANIFEST_BLOB="4976e9d75acf8a258a1294e36f88f44ca0fa6519"
M04_PREVIOUS_BUILD="0.1.0-ux4"
M04_LEGACY3_BUILD="0.1.0-ux3"
M04_LEGACY3_MANIFEST_BLOB="f597bb586dd29059210befea0e09d93d2d87cb41"
M04_LEGACY3_UI_BLOB="bb5882befd5e15962df39ca1388629b45b5d33fc"
M04_PREVIOUS_UI_BLOB="bb5882befd5e15962df39ca1388629b45b5d33fc"
M04_PREVIOUS_MANIFEST_BLOB="4a20bbe1f1c7622ee54a10761f52fe719130024a"
M04_LEGACY2_BUILD="0.1.0-ux2"
M04_LEGACY2_UI_BLOB="bb5882befd5e15962df39ca1388629b45b5d33fc"
M04_LEGACY2_MANIFEST_BLOB="965aa666b796c8502967a84ccb060695425538e6"
M04_ROOT="/opt/vfops-modules/m04"
M04_RUNTIME="$M04_ROOT/current/vf-system-care.sh"


# P07-M05 新服务器初始化 has its OWN runtime/build and no M03/M04 installer calls.
# Exact published M05 artifact: no fallback to M03/M04 installers.
# M05-only official build; no other module or Production writes.
M05_BUILD_EXPECTED="0.1.0-m05-ux16-runtime-identity-catalog"
M05_PREVIOUS_OFFICIAL_BUILD="0.1.0-m05-ux15-rc4-runtime-compat"
M05_UPGRADE_FROM="0.1.0-m05-candidate2"
M05_UPGRADE_FROM2="0.1.0-m05-existing-safe1"
M05_UPGRADE_FROM3="0.1.0-m05-clean-host-guard1"
M05_UPGRADE_FROM4="0.1.0-m05-pycache-safe1"
M05_UPGRADE_FROM5="0.1.0-m05-cp-reinstall-plan1"
M05_UPGRADE_FROM6="0.1.0-m05-provider-neutral-reinstall1"
M05_UPGRADE_FROM7="0.1.0-m05-no-fake-reinstall1"
M05_UPGRADE_FROM8="0.1.0-m05-compact-ux1"
M05_UPGRADE_FROM9="0.1.0-m05-db-first-ux2"
M05_UPGRADE_FROM10="0.1.0-m05-db-first-guard-ux3"
M05_UPGRADE_FROM11="0.1.0-m05-db-first-guard-ux4"
M05_UPGRADE_FROM12="0.1.0-m05-db-first-guard-ux5"
M05_UPGRADE_FROM13="0.1.0-m05-official-db-choice-ux6"
M05_UPGRADE_FROM14="0.1.0-m05-ux7-terminal-design"
M05_UPGRADE_FROM15="0.1.0-m05-ux8-atomic-backup-guard"
M05_UPGRADE_FROM16="0.1.0-m05-ux9-real-backup-identity"
M05_UPGRADE_FROM17="0.1.0-m05-ux10-bootstrap-ux-failstop"
M05_UPGRADE_FROM18="0.1.0-m05-ux11-toolbox-lock"
M05_UPGRADE_FROM19="0.1.0-m05-ux12-apt-failstop"
M05_UPGRADE_FROM20="0.1.0-m05-ux13-provider-neutral"
M05_UPGRADE_FROM21="0.1.0-m05-ux14-verified-pycache"
M05_ROOT="/opt/vfops-modules/m05"
M05_RUNTIME="$M05_ROOT/current/bin/vfops-init-entry"
# M05 is published as an immutable reviewed public Release ZIP.
# Never install M03/M04 in its place and verify SHA-256 before extraction.
M05_BUNDLE_URL="https://github.com/llhzx2018/core-free-runner-public/releases/download/p07-m05-v0.1.0-ux16-runtime-identity-catalog-20261126/P07-M05-0.1.0-m05-ux16-runtime-identity-catalog.zip"
M05_BUNDLE_SHA256="5445a006327969ca9c3987680ae808def4a4991bd833a0ed176eeb5ab671c095"
# Immutable private Owner Trial .run identity, never a public download source.
M05_OFFLINE_TRIAL_SHA256="e42b6b3c59719f6ec189e4c62b7cfc54385aaa6e566c8f92ca5306246f022bbb"
M05_INSTALLER_URL="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/35e3fbcb1e8c40042558f9f163e4215570074793/installers/p07-m05-atomic.py"
M05_INSTALLER_BLOB="17e47121ac27f31162d93a72aa0b1dbea602ea01"
# Read-only first; on exact cache-only diagnosis, Owner can explicitly quarantine
# generated *.pyc from an otherwise byte-identical M05 release. Never delete.
M05_CACHE_RECOVERY_URL="https://github.com/llhzx2018/core-free-runner-public/releases/download/p07-m05-v0.1.0-pycache-safe1-20261113/P07-M05-CACHE-RECOVERY.py"
M05_CACHE_RECOVERY_BLOB="ab185d13f3db07b76bd2ccc5da80263acbeffa3c"

C_RESET=''; C_BOLD=''; C_CYAN=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_GRAY=''
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_CYAN=$'\033[36m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'; C_GRAY=$'\033[90m'
fi

say() { printf '%b\n' "$*"; }
pause_menu() { [[ -t 0 ]] || return 0; printf '\n按 Enter 返回主菜单...'; read -r _ || true; }
screen_clear() { if [[ -t 0 && -t 1 && -z "${NO_COLOR:-}" ]]; then printf '\033[2J\033[H'; fi; }

show_header() {
  screen_clear
  say "${C_CYAN}┌──────────────────────────────────────────────────────────────┐${C_RESET}"
  say "${C_CYAN}│${C_RESET}  ${C_BOLD}服务器工具箱${C_RESET}   ${C_GRAY}${VERSION}${C_RESET}                                       ${C_CYAN}│${C_RESET}"
  say "${C_CYAN}└──────────────────────────────────────────────────────────────┘${C_RESET}"
  say
}

show_menu() {
  show_header
  say "${C_BOLD}功能：5 项${C_RESET}"
  say
  say "  ${C_CYAN}1.${C_RESET} 网络代理节点        ${C_GRAY}V2Ray代理${C_RESET}"
  say "  ${C_CYAN}2.${C_RESET} 服务器性能检测      ${C_GRAY}VPS验机${C_RESET}"
  say "  ${C_CYAN}3.${C_RESET} 网站与数据          ${C_GRAY}网站/数据库/备份${C_RESET}"
  say "  ${C_CYAN}4.${C_RESET} 服务器维护与安全    ${C_GRAY}更新/清理/安全${C_RESET}"
  say "  ${C_CYAN}5.${C_RESET} 新服务器初始化      ${C_GRAY}空机安装/现有环境检查${C_RESET}"
  say "  ${C_GRAY}0.${C_RESET} 退出"
  say
  say "${C_GRAY}选择模块后再操作；打开菜单本身不修改服务器。${C_RESET}"
}

m01_verified_current() {
  local current="$M01_ROOT/current" root="$M01_ROOT/current" name expected count=0 version='' installed=''
  [[ -L "$current" ]] || return 1
  local link
  link="$(readlink "$current")"
  [[ "$link" =~ ^releases/([A-Za-z0-9._-]+)$ ]] || return 1
  installed="${BASH_REMATCH[1]}"
  [[ -f "$root/MANIFEST.sha256" && ! -L "$root/MANIFEST.sha256" &&
     -f "$root/VERSION" && ! -L "$root/VERSION" ]] || return 1
  [[ "$(cat "$root/VERSION")" == "$installed" ]] || return 1
  # Verify BOTH exact old and exact future target; never accept a self-signed
  # former manager simply because its files match its own rewritten manifest.
  local expected_manifest=''
  case "$installed" in
    "$M01_BOOTSTRAP_BUILD") expected_manifest="$M01_BOOTSTRAP_MANIFEST_SHA256" ;;
    "$M01_PREVIOUS_BUILD") expected_manifest="$M01_PREVIOUS_MANIFEST_SHA256" ;;
    "$M01_LEGACY1_BUILD") expected_manifest="$M01_LEGACY1_MANIFEST_SHA256" ;;
    "$VF_NODE_EXPECTED") expected_manifest="$M01_TARGET_MANIFEST_SHA256" ;;
    *) return 1 ;;
  esac
  [[ "$(sha256_file "$root/MANIFEST.sha256" 2>/dev/null || true)" == "$expected_manifest" ]] || return 1
  declare -A seen=()
  while read -r expected name; do
    [[ -n "$expected" && -n "$name" ]] || continue
    [[ "$expected" =~ ^[a-f0-9]{64}$ ]] || return 1
    [[ "$name" =~ ^(lib/)?[A-Za-z0-9._-]+$ && "$name" != '.' && "$name" != '..' ]] || return 1
    [[ ! -v seen[$name] ]] || return 1
    seen[$name]=1
    [[ -f "$root/$name" && ! -L "$root/$name" ]] || return 1
    [[ "$(sha256_file "$root/$name" 2>/dev/null || true)" == "$expected" ]] || return 1
    count=$((count + 1))
  done < "$root/MANIFEST.sha256"
  [[ "$count" -eq 10 ]] || return 1
  version="$(NO_COLOR=1 bash "$M01_RUNTIME" --version 2>/dev/null | awk '{print $NF}' || true)"
  [[ "$version" == "$installed" ]]
}

ensure_m01_current() {
  p07_three_ux_route P07-M01
}

run_network_node() {
  screen_clear
  ensure_m01_current || return $?
  # Explicitly open ONLY the manager menu: never run implicit non-TTY install.
  bash "$M01_RUNTIME"
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    return 127
  fi
}

# M02 UX3 uses a complete, SHA-verified module manifest (not the ZIP's
# checksum as a raw vps-audit.sh digest). All bytes are checked before
# executing even --version from the installed archive.
m02_verified_new_release() {
  local root="$1" expected_meta="${2:-$P07_M02_META_SHA256}" expected_build="${3:-$VPS_AUDIT_BUILD_EXPECTED}"
  [[ -d "$root" && -f "$root/MODULE_MANIFEST.json" &&
     ! -L "$root/MODULE_MANIFEST.json" &&
     -f "$root/VERSION" && ! -L "$root/VERSION" &&
     -f "$root/vps-audit.sh" && ! -L "$root/vps-audit.sh" ]] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -B - "$root" "$expected_meta" "$expected_build" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1])
expected_meta=sys.argv[2]
expected_build=sys.argv[3]
try:
    record=root/"MODULE_MANIFEST.json"
    raw=record.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected_meta:
        raise ValueError("untrusted manifest")
    meta=json.loads(raw)
    if (meta.get("schema")!="vf.p07.ux.module-bundle.v1" or
        meta.get("module_id")!="P07-M02" or
        meta.get("module_build_id")!=expected_build or
        meta.get("entrypoint")!="vps-audit.sh" or
        meta.get("installation_isolation")!="P07-M02_ONLY"):
        raise ValueError("module identity")
    files=meta.get("files")
    if not isinstance(files,dict) or set(files)!={"vps-audit.sh","VERSION"}:
        raise ValueError("unexpected module members")
    found=set()
    for member in root.rglob("*"):
        if member.is_symlink() or not member.is_file():
            raise ValueError("link, special node or directory")
        found.add(member.relative_to(root).as_posix())
    if found!={"MODULE_MANIFEST.json","vps-audit.sh","VERSION"}:
        raise ValueError("undeclared runtime file")
    for name,digest in files.items():
        if not isinstance(digest,str) or len(digest)!=64:
            raise ValueError("bad digest")
        if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest:
            raise ValueError("runtime tamper")
    if (root/"VERSION").read_text().strip()!=expected_build:
        raise ValueError("wrong version")
except (OSError,ValueError,TypeError,KeyError,UnicodeError):
    raise SystemExit(13)
PY
}

m02_verified_current() {
  local current="$M02_ROOT/current" script="$M02_ROOT/current/vps-audit.sh"
  local installed='' link actual version build
  [[ -L "$current" ]] || return 1
  link="$(readlink "$current")"
  [[ "$link" =~ ^releases/([A-Za-z0-9._-]+)$ ]] || return 1
  installed="${BASH_REMATCH[1]}"
  [[ -f "$script" && ! -L "$script" ]] || return 1
  if [[ "$installed" == "$VPS_AUDIT_BUILD_EXPECTED" ]]; then
    m02_verified_new_release "$current" || return 1
    version="$(NO_COLOR=1 bash "$script" --version 2>/dev/null | awk '{print $NF}' || true)"
    build="$(NO_COLOR=1 bash "$script" --build-id 2>/dev/null || true)"
    [[ "$version" == "$VPS_AUDIT_EXPECTED" && "$build" == "$installed" ]]
    return
  fi
  if [[ "$installed" == "2.1.1-ux3" ]]; then
    m02_verified_new_release "$current" "$P07_M02_UX3_META_SHA256" "$installed" || return 1
    version="$(NO_COLOR=1 bash "$script" --version 2>/dev/null | awk '{print $NF}' || true)"
    build="$(NO_COLOR=1 bash "$script" --build-id 2>/dev/null || true)"
    [[ "$version" == "$VPS_AUDIT_EXPECTED" && "$build" == "$installed" ]]
    return
  fi
  actual="$(sha256_file "$script" 2>/dev/null || true)"
  [[ "$actual" =~ ^[a-f0-9]{64}$ ]] || return 1
  # Keep the existing official no-manifest install valid after a later update.
  # Do not trust a newer release solely on a self-edited local checksum.
  local required_sha=''
  case "$installed" in
    "$VPS_AUDIT_BOOTSTRAP_BUILD") required_sha="$VPS_AUDIT_BOOTSTRAP_SHA256" ;;
    "$VPS_AUDIT_PREVIOUS_BUILD") required_sha="$VPS_AUDIT_PREVIOUS_SHA256" ;;
    "$VPS_AUDIT_LEGACY1_BUILD") required_sha="$VPS_AUDIT_LEGACY1_SHA256" ;;
    *) return 1 ;;
  esac
  [[ "$actual" == "$required_sha" ]] || return 1
  if [[ -f "$current/MANIFEST.sha256" && ! -L "$current/MANIFEST.sha256" ]]; then
    local expected name
    read -r expected name < "$current/MANIFEST.sha256" || return 1
    [[ "$name" == "vps-audit.sh" && "$expected" == "$actual" ]] || return 1
    [[ "$(wc -l < "$current/MANIFEST.sha256")" -eq 1 ]] || return 1
  else
    [[ "$installed" == "$VPS_AUDIT_BOOTSTRAP_BUILD" ]] || return 1
  fi
  version="$(NO_COLOR=1 bash "$script" --version 2>/dev/null | awk '{print $NF}' || true)"
  build="$(NO_COLOR=1 bash "$script" --build-id 2>/dev/null || true)"
  [[ -n "$version" && "$version" =~ ^V[0-9]+\.[0-9]+\.[0-9]+$ &&
     "$build" == "$installed" ]]
}

ensure_m02_current() {
  # Keep the original verified UX2 -> UX3 transition as its own selection.
  # The next selection can then offer the separately confirmed UX3 -> UX4.
  if [[ -L "$M02_ROOT/current" && "$(readlink "$M02_ROOT/current")" == "releases/2.1.1-ux2" ]]; then
    p07_three_ux_route P07-M02
    return $?
  fi
  local script="" digest="" rc=0
  for cmd in curl sha1sum python3 mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || { say "P07-M02：缺少 $cmd，未执行操作。" >&2; return 3; }
  done
  script="$(mktemp -t p07-m02-ux4-owner-route.XXXXXXXX)" || return 13
  chmod 0600 "$script"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
      --location --max-time 60 "$P07_M02_ROUTE_URL" -o "$script"; then
    rm -f -- "$script"
    say 'P07-M02：官方升级入口无法下载；原模块保持不变。' >&2
    return 4
  fi
  digest="$(p07_git_blob_sha1 "$script" 2>/dev/null || true)"
  if [[ "$digest" != "$P07_M02_ROUTE_BLOB" ]]; then
    rm -f -- "$script"
    say 'P07-M02：官方升级入口身份不符，已停止。' >&2
    return 6
  fi
  if python3 -B "$script" P07-M02; then rc=0; else rc=$?; fi
  rm -f -- "$script"
  return "$rc"
}

rollback_m02_current() {
  # P07-M02 服务器性能检测（VPS 验机）: revert ONLY its current pointer.
  # A valid newer M02 build can roll back to any retained verified M02 build.
  local build="${1:-}" confirm="${2:-}" current old target actual version reported fd link
  local staged_back=""
  [[ "$(id -u)" == "0" &&
     "$build" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ &&
     "$confirm" == "P07-M02:$build" ]] || return 13
  for cmd in flock sha256sum readlink; do command -v "$cmd" >/dev/null 2>&1 || return 13; done
  [[ -d /opt/vfops-modules && ! -L /opt/vfops-modules &&
     -d "$M02_ROOT" && ! -L "$M02_ROOT" &&
     -d "$M02_ROOT/releases" && ! -L "$M02_ROOT/releases" &&
     ! -L "$M02_ROOT/.install.lock" ]] || return 13
  exec {fd}>"$M02_ROOT/.install.lock" || return 13
  flock -x "$fd" || return 13
  # A failed M02 upgrade may leave a damaged active build; allow an explicit
  # rollback to a VERIFIED retained M02 version, but never follow foreign links.
  current="$M02_ROOT/current"
  [[ -L "$current" ]] || return 13
  old="$(readlink "$current")"
  [[ "$old" =~ ^releases/[A-Za-z0-9._-]+$ &&
     -d "$M02_ROOT/$old" && ! -L "$M02_ROOT/$old" ]] || return 13
  target="$M02_ROOT/releases/$build"
  [[ -d "$target" && ! -L "$target" ]] || return 13
  if [[ "$build" == "$VPS_AUDIT_BUILD_EXPECTED" ]]; then
    m02_verified_new_release "$target" || return 13
  elif [[ "$build" == "2.1.1-ux3" ]]; then
    m02_verified_new_release "$target" "$P07_M02_UX3_META_SHA256" "$build" || return 13
  else
    [[ -f "$target/MANIFEST.sha256" && ! -L "$target/MANIFEST.sha256" &&
       -f "$target/vps-audit.sh" && ! -L "$target/vps-audit.sh" ]] || return 13
    local manifest_line line_count
    manifest_line="$(cat "$target/MANIFEST.sha256")" || return 13
    line_count="$(wc -l < "$target/MANIFEST.sha256")" || return 13
    [[ "$line_count" == 1 ]] || return 13
    actual="$(sha256_file "$target/vps-audit.sh" 2>/dev/null || true)"
    [[ "$actual" =~ ^[a-f0-9]{64}$ &&
       "$manifest_line" == "$actual  vps-audit.sh" ]] || return 13
  fi
  version="$(NO_COLOR=1 bash "$target/vps-audit.sh" --version 2>/dev/null | awk '{print $NF}' || true)"
  reported="$(NO_COLOR=1 bash "$target/vps-audit.sh" --build-id 2>/dev/null || true)"
  [[ "$version" =~ ^V[0-9]+\.[0-9]+\.[0-9]+$ &&
     "$reported" == "$build" ]] || return 13
  if [[ "$build" == "$VPS_AUDIT_BUILD_EXPECTED" ]]; then
    [[ "$version" == "$VPS_AUDIT_EXPECTED" ]] || return 13
  fi
  if [[ "$old" != "releases/$build" ]]; then
    link="$M02_ROOT/.current-rollback-$$"
    [[ ! -e "$link" && ! -L "$link" ]] || return 13
    ln -s "releases/$build" "$link" || return 13
    mv -Tf -- "$link" "$current" || { rm -f -- "$link"; return 13; }
    if ! m02_verified_current; then
      # The original verified release remains on disk. Restore only m02/current.
      staged_back="$M02_ROOT/.current-recovery-$$"
      if [[ ! -e "$staged_back" && ! -L "$staged_back" ]]; then
        ln -s "$old" "$staged_back" &&
          mv -Tf -- "$staged_back" "$current" || true
      fi
      rm -f -- "$staged_back" 2>/dev/null || true
      return 13
    fi
  fi
  say "P07-M02 服务器性能检测（VPS 验机）：已恢复本模块 $build；其他模块未操作。"
}
run_vps_audit() {
  screen_clear
  say "${C_CYAN}正在启动 P07-M02 服务器性能检测 ${VPS_AUDIT_PUBLIC}…${C_RESET}"
  ensure_m02_current || return $?
  # Only the explicit M02 executable runs; no M01/M03/M04/M05 install path.
  bash "$M02_ROOT/current/vps-audit.sh"
}


local_server_ops_version() {
  command -v vfops >/dev/null 2>&1 || return 1
  NO_COLOR=1 vfops --version 2>/dev/null || true
}

local_server_ops_build() {
  command -v vfops >/dev/null 2>&1 || return 1
  local entry root value
  entry="$(readlink -f "$(command -v vfops)" 2>/dev/null || true)"
  case "$entry" in
    */bin/vfops-user) root="${entry%/bin/vfops-user}" ;;
    */bin/vfops) root="${entry%/bin/vfops}" ;;
    *) return 1 ;;
  esac
  [[ -f "$root/BUILD_ID" ]] || return 1
  IFS= read -r value < "$root/BUILD_ID" || return 1
  printf '%s' "$value"
}

m03_verified_current() {
  local root='/opt/vf-server-ops' entry entry_rel expected name actual count=0
  [[ -d "$root" && ! -L "$root" ]] || return 1
  command -v vfops >/dev/null 2>&1 || return 1
  entry="$(readlink -f "$(command -v vfops)" 2>/dev/null || true)"
  case "$entry" in
    /opt/vf-server-ops/bin/vfops|/opt/vf-server-ops/bin/vfops-user) ;;
    *) return 1 ;;
  esac
  [[ -f "$root/BUILD_ID" && ! -L "$root/BUILD_ID" &&
     -f "$root/.runtime-manifest.gitblob" &&
     ! -L "$root/.runtime-manifest.gitblob" ]] || return 1
  local installed
  installed="$(cat "$root/BUILD_ID")"
  # Accept exact M03 historical releases 115/135/136/137/138/139/140/141/142/144/145 after full manifest and file verification.
  # All file Git blobs must match the pinned manifest; unknown builds fail closed.
  local trusted_manifest=''
  case "$installed" in
    "$VF_SERVER_OPS_BUILD_EXPECTED") trusted_manifest="$VF_SERVER_OPS_MANIFEST_BLOB" ;;
    "$M03_OFFICIAL145_BUILD") trusted_manifest="$M03_OFFICIAL145_MANIFEST_BLOB" ;;
    "$M03_OFFICIAL144_BUILD") trusted_manifest="$M03_OFFICIAL144_MANIFEST_BLOB" ;;
    "$M03_OFFICIAL142_BUILD") trusted_manifest="$M03_OFFICIAL142_MANIFEST_BLOB" ;;
    "$M03_OFFICIAL141_BUILD") trusted_manifest="$M03_OFFICIAL141_MANIFEST_BLOB" ;;
    "$M03_OFFICIAL140_BUILD") trusted_manifest="$M03_OFFICIAL140_MANIFEST_BLOB" ;;
    "$M03_PREVIOUS_BUILD") trusted_manifest="$M03_PREVIOUS_MANIFEST_BLOB" ;;
    "$M03_LEGACY138_BUILD") trusted_manifest="$M03_LEGACY138_MANIFEST_BLOB" ;;
    "$M03_LEGACY137_BUILD") trusted_manifest="$M03_LEGACY137_MANIFEST_BLOB" ;;
    "$M03_BOOTSTRAP_BUILD") trusted_manifest="$M03_BOOTSTRAP_MANIFEST_BLOB" ;;
    "$M03_LEGACY135_BUILD") trusted_manifest="$M03_LEGACY135_MANIFEST_BLOB" ;;
    "$M03_LEGACY115_BUILD") trusted_manifest="$M03_LEGACY115_MANIFEST_BLOB" ;;
    *) return 1 ;;
  esac
  [[ "$(p07_git_blob_sha1 "$root/.runtime-manifest.gitblob" 2>/dev/null || true)" == "$trusted_manifest" ]] || return 1
  declare -A seen=()
  while read -r expected name; do
    [[ -n "$expected" && -n "$name" ]] || continue
    [[ "$expected" =~ ^[a-f0-9]{40}$ ]] || return 1
    [[ "$name" =~ ^(bin|lib|components)/[A-Za-z0-9_./-]+$ || "$name" == BUILD_ID ]] || return 1
    [[ "$name" != /* && "$name" != *../* && "$name" != */.. && "$name" != '..' ]] || return 1
    [[ ! -v seen[$name] ]] || return 1
    seen[$name]=1
    [[ -f "$root/$name" && ! -L "$root/$name" ]] || return 1
    actual="$(p07_git_blob_sha1 "$root/$name" 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] || return 1
    count=$((count + 1))
    [[ "$count" -le 240 ]] || return 1
  done < "$root/.runtime-manifest.gitblob"
  [[ "$count" -ge 50 ]] || return 1
  # The CLI that will execute must itself be in the verified manifest.
  entry_rel="${entry#/opt/vf-server-ops/}"
  [[ -v seen[$entry_rel] ]] || return 1
  # Only after the pinned manifest and runtime tree pass may root execute
  # even harmless-looking --build-id/--version calls from the installed tree.
  [[ "$(NO_COLOR=1 vfops --build-id 2>/dev/null || true)" == "$installed" ]] || return 1
  [[ "$(NO_COLOR=1 vfops --version 2>/dev/null || true)" == "$VF_SERVER_OPS_EXPECTED" ]]
}

ensure_server_ops_current() {
  local prior='' answer=''
  if m03_verified_current; then
    prior="$(cat /opt/vf-server-ops/BUILD_ID)"
    if [[ "$prior" == "$VF_SERVER_OPS_BUILD_EXPECTED" ]]; then return 0; fi
    [[ "$prior" == "$M03_OFFICIAL145_BUILD" || "$prior" == "$M03_OFFICIAL144_BUILD" || "$prior" == "$M03_OFFICIAL142_BUILD" || "$prior" == "$M03_OFFICIAL141_BUILD" || "$prior" == "$M03_OFFICIAL140_BUILD" || "$prior" == "$M03_PREVIOUS_BUILD" || "$prior" == "$M03_LEGACY138_BUILD" || "$prior" == "$M03_LEGACY137_BUILD" || "$prior" == "$M03_BOOTSTRAP_BUILD" || "$prior" == "$M03_LEGACY135_BUILD" || "$prior" == "$M03_LEGACY115_BUILD" ]] || return 13
    say "P07-M03 网站与数据：已核验旧正式版 $prior，新版本 $VF_SERVER_OPS_BUILD_EXPECTED。"
    say '仅升级本模块程序；保留上一个正式运行时用于回滚，不操作网站、数据库或 DNS。'
    if [[ ! -t 0 || ! -t 1 ]]; then
      say '需要本人在交互式 SSH 终端确认升级，非交互模式未修改。'
      return 7
    fi
    printf '确认仅升级 P07-M03 网站与数据？[y/N]：'
    read -r answer || answer=''
    [[ "$answer" =~ ^[Yy]$ ]] || { say '升级取消，旧版保留。'; return 7; }
  elif [[ -e /opt/vf-server-ops || -L /opt/vf-server-ops ]]; then
    # Read only a bounded, sanitized build identity. Do not execute unknown code.
    local detected='无法识别'
    if [[ -f /opt/vf-server-ops/BUILD_ID && ! -L /opt/vf-server-ops/BUILD_ID ]]; then
      local build_text=''
      IFS= read -r build_text < /opt/vf-server-ops/BUILD_ID || true
      [[ "$build_text" =~ ^0[.]1[.]0-release[0-9]+$ ]] && detected="$build_text"
    fi
    say "${C_RED}P07-M03 网站与数据：现有安装未通过可信来源与逐文件校验；检测版本：$detected。${C_RESET}" >&2
    say '已保留原有程序、网站和数据库。只有逐文件核验的正式旧版才可升级；不会强行覆盖异常运行时。' >&2
    return 13
  fi

  for cmd in curl sha1sum mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || {
      say "${C_RED}P07-M03 网站与数据：缺少 $cmd；未执行安装。${C_RESET}" >&2
      return 3
    }
  done
  local tmp rc
  tmp="$(mktemp -t p07-server-ops.XXXXXX)"
  chmod 700 "$tmp"
  if ! curl -fsSL "$VF_SERVER_OPS_INSTALLER" -o "$tmp"; then
    rm -f "$tmp"
    say "${C_RED}✗ 网站与数据模块入口下载失败。${C_RESET}" >&2
    return 4
  fi
  # Fetch one immutable M03-only source. Never run the mutable main branch
  # installer, even though its nested runtime blobs are checked separately.
  if [[ "$(p07_git_blob_sha1 "$tmp" 2>/dev/null || true)" != "$VF_SERVER_OPS_INSTALLER_BLOB" ]]; then
    rm -f "$tmp"
    say "${C_RED}P07-M03 网站与数据：安装器身份不匹配，已停止；其他模块未操作。${C_RESET}" >&2
    return 6
  fi
  if ! bash -n "$tmp"; then
    rm -f "$tmp"
    say "${C_RED}✗ 网站与数据模块入口语法异常。${C_RESET}" >&2
    return 5
  fi

  set +e
  # P07-M03 public updater's CLI contract REQUIRES explicit `install`.
  # A bare invocation fails its argument guard before ZIP transfer begins.
  # This Toolbox is the sole Owner-confirmed caller; never infer a default verb.
  P07_TOOLBOX_PARENT=1 P07_NO_EXEC=1 bash "$tmp" install
  rc=$?
  set -e
  rm -f "$tmp"
  [[ "$rc" == 0 ]] || return "$rc"
  m03_verified_current || return 13
  [[ "$(cat /opt/vf-server-ops/BUILD_ID)" == "$VF_SERVER_OPS_BUILD_EXPECTED" ]] || return 13
  return 0
}

rollback_m03_previous() {
  # P07-M03 网站与数据: independent runtime restore, NOT site backup restore.
  # All site migration, data restoration, CloudPanel and DNS functions remain off.
  local build="${1:-}" confirmation="${2:-}" tmp actual rc
  [[ "$(id -u)" == 0 &&
     "$build" =~ ^0[.]1[.]0-release[0-9]+$ &&
     "$confirmation" == "P07-M03:$build" ]] || return 13
  for cmd in curl sha1sum mktemp; do command -v "$cmd" >/dev/null 2>&1 || return 13; done
  tmp="$(mktemp -t p07-m03-module-rollback.XXXXXXXX)" || return 13
  chmod 0600 "$tmp"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 60 "$M03_ROLLBACK_INSTALLER_URL" -o "$tmp"; then
    rm -f "$tmp"; return 4
  fi
  actual="$(p07_git_blob_sha1 "$tmp" 2>/dev/null || true)"
  if [[ "$actual" != "$M03_ROLLBACK_INSTALLER_BLOB" ]]; then
    rm -f "$tmp"; return 6
  fi
  set +e
  bash "$tmp" restore-previous "$build" "$confirmation"
  rc=$?
  set -e
  rm -f "$tmp"
  return "$rc"
}

server_ops_root() {
  local entry
  entry="$(readlink -f "$(command -v vfops)" 2>/dev/null || true)"
  case "$entry" in
    */bin/vfops-user) printf '%s' "${entry%/bin/vfops-user}" ;;
    */bin/vfops) printf '%s' "${entry%/bin/vfops}" ;;
    *) return 1 ;;
  esac
}

# Same public Toolbox URL; release115 remains stable, release124 is an explicit safe-diagnostic trial.
# The release124 OWNER trial installs in a separate root-only slot. Never auto-migrate.
P07_OWNER124_SHA256="fd39e3dabb9a3ad32e39622206edd01f942f30ba4f40cdc86e9ea0d7aab8aa8d"
P07_OWNER124_URL="https://api.github.com/repos/llhzx2018/core-free-runner-public/releases/assets/727279744"
P07_OWNER124_BOOTSTRAP="https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/1a2ecbd84210bcc81c1722c9a781e368cae916e7/installers/p07-owner-test124.sh"
P07_OWNER124_BOOTSTRAP_BLOB="258f64f8b6e2700b9bad514749e2b26bdae32239"

run_server_ops_owner124_trial() {
  if [[ "$(id -u)" != 0 ]]; then
    say "✗ 请在新服务器以 root 运行试用版。"
    return 13
  fi
  if command -v vfops-rc124 >/dev/null 2>&1 && \
     [[ "$(NO_COLOR=1 vfops-rc124 --build-id 2>/dev/null || true)" == "0.1.0-release124" ]]; then
    say "已安装 release124 试用版，直接进入。"
    vfops-rc124
    return $?
  fi
  if [[ "$(local_server_ops_build || true)" != "0.1.0-release115" ]] || \
     [[ ! -f /opt/vf-server-ops/BUILD_ID ]] || \
     [[ "$(cat /opt/vf-server-ops/BUILD_ID)" != "0.1.0-release115" ]]; then
    say "正式版 release115 未核实；请先选正式版，不自动覆盖现有安装。"
    return 13
  fi
  local cmd tmp rc
  for cmd in curl python3 sha256sum; do
    command -v "$cmd" >/dev/null 2>&1 || {
      say "✗ 缺少试用安装依赖：$cmd。未修改现有版本。"
      return 13
    }
  done
  tmp="$(mktemp -t p07-owner124-entry.XXXXXXXX)" || return 13
  chmod 700 "$tmp"
  if ! curl -fsSL --proto '=https' --proto-redir '=https' \
       --connect-timeout 15 --max-time 90 "$P07_OWNER124_BOOTSTRAP" -o "$tmp"; then
    rm -f -- "$tmp"
    say "✗ 试用版入口下载失败，正式版保持不变。"
    return 13
  fi
  if ! python3 -B - "$tmp" "$P07_OWNER124_BOOTSTRAP_BLOB" <<'PY'
import hashlib,sys
data=open(sys.argv[1],"rb").read()
value=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
if value!=sys.argv[2]:
    raise SystemExit(13)
PY
  then
    rm -f -- "$tmp"
    say "✗ 试用入口完整性校验失败，已停止。"
    return 13
  fi
  say "安装 release124 独立试用版；保留 release115，不自动迁移或修改 DNS。"
  P07_TRIAL_URL="$P07_OWNER124_URL" P07_TRIAL_SHA256="$P07_OWNER124_SHA256" \
    bash "$tmp"
  rc=$?
  rm -f -- "$tmp"
  if [[ "$rc" != 0 ]]; then
    say "✗ 试用安装未完成；正式版未被替换。"
    return "$rc"
  fi
  [[ "$(NO_COLOR=1 vfops-rc124 --build-id 2>/dev/null || true)" == "0.1.0-release124" ]] || return 13
  vfops-rc124
}

# Nonformal release143 owner-trial: deliberately published installable runtime.
# Exact candidate is bound to one source SHA and SHA-256. This does NOT
# promote vfops stable or authorize the original 18-site data migration.
P07_OWNER143_SHA256="018a29a407a30fe5e667cd42cb1b7e47f99b29df01003d9a7aeb7e4cc7ba1850"
P07_OWNER143_SOURCE_SHA="6a6f6e56b8c8195eb9f254cef019d5d395afa83c"
P07_OWNER143_URL="https://api.github.com/repos/llhzx2018/core-free-runner-public/releases/assets/736140731"

owner143_trial_installed() {
  local entry value
  [[ -f /opt/vf-server-ops-rc143/BUILD_ID &&
     ! -L /opt/vf-server-ops-rc143 &&
     -f /opt/vf-server-ops-rc143/.owner-trial-source &&
     ! -L /opt/vf-server-ops-rc143/.owner-trial-source ]] || return 1
  IFS= read -r value < /opt/vf-server-ops-rc143/.owner-trial-source || return 1
  [[ "$value" == "$P07_OWNER143_SOURCE_SHA" &&
     "$(cat /opt/vf-server-ops-rc143/BUILD_ID)" == "0.1.0-release143" ]] || return 1
  entry="$(readlink -f /usr/local/bin/vfops-rc143 2>/dev/null || true)"
  case "$entry" in
    /opt/vf-server-ops-rc143/bin/vfops|/opt/vf-server-ops-rc143/bin/vfops-user) ;;
    *) return 1 ;;
  esac
  [[ -x /usr/local/bin/vfops-rc143 ]] || return 1
  [[ "$(NO_COLOR=1 /usr/local/bin/vfops-rc143 --build-id 2>/dev/null || true)" == "0.1.0-release143" ]]
}

run_server_ops_owner143_trial() {
  if [[ "$(id -u)" != 0 ]]; then
    say "✗ 请在新服务器使用 root 运行 release143 试用版。"
    return 13
  fi
  if owner143_trial_installed; then
    say "已安装并核对 release143 当前试用版，直接进入。"
    /usr/local/bin/vfops-rc143
    return $?
  fi
  local cmd tmp inspect stable_before='' stable_after='' stable_link='' rc entry marker tmpmarker
  for cmd in curl sha256sum python3 bash readlink mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || {
      say "✗ 缺少下载或校验所需系统命令：$cmd。未修改服务器。"
      return 13
    }
  done
  if [[ -f /opt/vf-server-ops/BUILD_ID ]]; then
    stable_before="$(sha256sum /opt/vf-server-ops/BUILD_ID | awk '{print $1}')"
  fi
  if [[ -e /usr/local/bin/vfops || -L /usr/local/bin/vfops ]]; then
    stable_link="$(readlink -f /usr/local/bin/vfops 2>/dev/null || true)"
  fi
  tmp="$(mktemp -t p07-owner143-entry.XXXXXXXX)" || return 13
  chmod 700 "$tmp"
  say "正在核验 release143 非正式试用候选；正式版和原迁移任务不会自动改动。"
  if ! curl -fsSL --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 180 --retry 2 \
        -H 'Accept: application/octet-stream' \
        "$P07_OWNER143_URL" -o "$tmp"; then
    rm -f -- "$tmp"
    say "✗ 最新试用包无法通过统一入口下载；没有使用旧版代替。"
    return 13
  fi
  if ! printf '%s  %s\n' "$P07_OWNER143_SHA256" "$tmp" |
      sha256sum -c --status; then
    rm -f -- "$tmp"
    say "✗ release143 包 SHA-256 不匹配；没有安装。"
    return 13
  fi
  if ! bash -n "$tmp"; then
    rm -f -- "$tmp"
    say "✗ release143 包 Shell 语法验证失败；没有安装。"
    return 13
  fi
  if ! inspect="$(bash "$tmp" --inspect)"; then
    rm -f -- "$tmp"
    say "✗ release143 包内部身份校验失败；没有安装。"
    return 13
  fi
  if ! printf '%s\n' "$inspect" | grep -Fxq "P07_TRIAL_SOURCE_SHA=$P07_OWNER143_SOURCE_SHA" ||
     ! printf '%s\n' "$inspect" | grep -Fxq 'P07_TRIAL_BUILD=0.1.0-release143' ||
     ! printf '%s\n' "$inspect" | grep -Fxq 'P07_TRIAL_PACKAGE_INTEGRITY=PASS' ||
     ! printf '%s\n' "$inspect" | grep -Fxq 'P07_TRIAL_VPS_WRITES=NONE'; then
    rm -f -- "$tmp"
    say "✗ 试用包版本、来源或只读检查不一致；没有安装。"
    return 13
  fi
  say "试用范围：安装与只读查看；不自动重导原四库、不停旧站、不切 DNS。"
  # The onefile installer independently asks for typed INSTALL in an
  # interactive terminal. Clear environment overrides before launching.
  set +e
  (
    unset P07_OWNER_TRIAL_TEST P07_ALLOW_NONROOT P07_INSTALL_DIR
    unset P07_PREVIOUS_DIR P07_BIN_LINK P07_PUBLIC_ROOT P07_NO_EXEC
    bash "$tmp" --install
  )
  rc=$?
  set -e
  rm -f -- "$tmp"
  if [[ "$rc" != 0 ]]; then
    say "✗ 非正式试用安装未完成；不会运行旧版本冒充成功。"
    return "$rc"
  fi
  if [[ ! -d /opt/vf-server-ops-rc143 ||
        -L /opt/vf-server-ops-rc143 ||
        ! -f /opt/vf-server-ops-rc143/BUILD_ID ||
        "$(cat /opt/vf-server-ops-rc143/BUILD_ID)" != "0.1.0-release143" ]]; then
    say "✗ 安装后 release143 目录或版本回读不正确。"
    return 13
  fi
  entry="$(readlink -f /usr/local/bin/vfops-rc143 2>/dev/null || true)"
  case "$entry" in
    /opt/vf-server-ops-rc143/bin/vfops|/opt/vf-server-ops-rc143/bin/vfops-user) ;;
    *) say "✗ 试用执行入口不属于独立安装目录。"; return 13 ;;
  esac
  if [[ "$(NO_COLOR=1 /usr/local/bin/vfops-rc143 --build-id 2>/dev/null || true)" != '0.1.0-release143' ]]; then
    say "✗ 独立执行文件构建回读失败。"
    return 13
  fi
  if [[ -n "$stable_before" ]]; then
    [[ -f /opt/vf-server-ops/BUILD_ID ]] || { say "✗ 正式版文件缺失，请停止。"; return 13; }
    stable_after="$(sha256sum /opt/vf-server-ops/BUILD_ID | awk '{print $1}')"
    [[ "$stable_after" == "$stable_before" ]] || { say "✗ 正式版版本文件发生变化，请停止。"; return 13; }
  fi
  if [[ -n "$stable_link" ]]; then
    [[ "$(readlink -f /usr/local/bin/vfops 2>/dev/null || true)" == "$stable_link" ]] ||
      { say "✗ 正式执行入口发生变化，请停止。"; return 13; }
  fi
  marker=/opt/vf-server-ops-rc143/.owner-trial-source
  [[ ! -L "$marker" ]] || { say "✗ 试用版来源标记路径不安全。"; return 13; }
  tmpmarker="$(mktemp -p /opt/vf-server-ops-rc143 .owner-trial-source.XXXXXXXX)" || return 13
  printf '%s\n' "$P07_OWNER143_SOURCE_SHA" > "$tmpmarker"
  chmod 600 "$tmpmarker"
  mv -f -- "$tmpmarker" "$marker"
  say "release143 已安装并核对；仅用于手工试用，正式版保持不变。"
  /usr/local/bin/vfops-rc143
}

m03_owner_trial_previous_pinned() {
  # Preliminary identity only; authenticated inner installer checks every RC3
  # file, permitted legacy extras and caches before atomic upgrade.
  local root="$M03_OWNER_TRIAL_ROOT"
  [[ -d "$root" && ! -L "$root" &&
     -d "$root/bin" && ! -L "$root/bin" &&
     -d "$root/lib" && ! -L "$root/lib" &&
     -d "$root/components" && ! -L "$root/components" &&
     -f "$root/BUILD_ID" && ! -L "$root/BUILD_ID" &&
     -f "$root/.runtime-manifest.gitblob" && ! -L "$root/.runtime-manifest.gitblob" &&
     -L "$M03_OWNER_TRIAL_BIN" ]] || return 1
  [[ "$(readlink "$M03_OWNER_TRIAL_BIN")" == "$root/bin/vfops-user" &&
     "$(cat "$root/BUILD_ID")" == "$M03_OWNER_TRIAL_PREVIOUS_BUILD" &&
     "$(p07_git_blob_sha1 "$root/.runtime-manifest.gitblob" 2>/dev/null || true)" == "$M03_OWNER_TRIAL_PREVIOUS_MANIFEST_BLOB" ]]
}

m03_verified_owner_trial() {
  # Authenticate EVERY trial runtime file before executing its CLI, not merely
  # the name, BUILD_ID or a self-provided manifest. Stable M03 is untouched.
  local root="$M03_OWNER_TRIAL_ROOT" expected name actual count=0
  [[ -d "$root" && ! -L "$root" && ! -L "$root/lib" &&
     ! -L "$root/bin" && ! -L "$root/components" && -f "$root/BUILD_ID" && ! -L "$root/BUILD_ID" &&
     -f "$root/.runtime-manifest.gitblob" &&
     ! -L "$root/.runtime-manifest.gitblob" &&
     -L "$M03_OWNER_TRIAL_BIN" ]] || return 1
  [[ "$(readlink "$M03_OWNER_TRIAL_BIN")" == "$root/bin/vfops-user" ]] || return 1
  [[ "$(cat "$root/BUILD_ID")" == "$M03_OWNER_TRIAL_BUILD" ]] || return 1
  [[ "$(p07_git_blob_sha1 "$root/.runtime-manifest.gitblob" 2>/dev/null || true)" == "$M03_OWNER_TRIAL_MANIFEST_BLOB" ]] || return 1
  declare -A seen=()
  while read -r expected name; do
    [[ "$expected" =~ ^[a-f0-9]{40}$ &&
       ( "$name" =~ ^(bin|lib|components)/[A-Za-z0-9_./-]+$ || "$name" == BUILD_ID ) ]] || return 1
    [[ "$name" != /* && "$name" != *../* && "$name" != */.. && "$name" != '..' ]] || return 1
    [[ ! -v seen[$name] ]] || return 1
    seen[$name]=1
    [[ -f "$root/$name" && ! -L "$root/$name" &&
       "$(readlink -f "$root/$name")" == "$root/$name" ]] || return 1
    actual="$(p07_git_blob_sha1 "$root/$name" 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] || return 1
    count=$((count+1))
    (( count <= 240 )) || return 1
  done < "$root/.runtime-manifest.gitblob"
  (( count >= 50 )) && [[ -v seen[bin/vfops-user] && -v seen[BUILD_ID] ]] || return 1
  [[ "$(NO_COLOR=1 "$M03_OWNER_TRIAL_BIN" --build-id 2>/dev/null || true)" == "$M03_OWNER_TRIAL_BUILD" ]]
}

run_m03_owner_trial() {
  screen_clear
  show_header
  say "P07-M03 网站与数据 / D04 服务器迁移 · 人工试用版"
  say "版本：$M03_OWNER_TRIAL_BUILD（独立维护版，真实迁移尚未验收）"
  say '旧 147-rc1 曾在全选22站时出现部分复制失败；请勿再用旧版重试。'
  say '新版本安装在独立目录，原失败任务和旧试用版全部保留。'
  say '已有失败任务的接收机先进入服务器迁移→4「继续未完成迁移（只读核查）」。'
  say '这一步不连旧服务器，不复制、导入或恢复数据库。'
  say '本试用程序安装在独立目录，不替换当前 release146；不自动迁移或改 DNS。'
  local answer='' file='' rc=0 source_kind=ABSENT action=安装
  if m03_verified_owner_trial; then
    say '已校验隔离试用版安装，无须重新下载。'
  else
    if m03_owner_trial_previous_pinned; then
      source_kind=RC3
      action=升级
      say '检测到已发行 RC3，可核验后升级；旧程序保留为恢复点。'
    elif [[ -e "$M03_OWNER_TRIAL_ROOT" || -L "$M03_OWNER_TRIAL_ROOT" ||
            -e "$M03_OWNER_TRIAL_BIN" || -L "$M03_OWNER_TRIAL_BIN" ||
            -e "$M03_OWNER_TRIAL_ROOT.previous" || -L "$M03_OWNER_TRIAL_ROOT.previous" ||
            -e "$M03_OWNER_TRIAL_ROOT.new" || -L "$M03_OWNER_TRIAL_ROOT.new" ]]; then
      say '已有试用目录、恢复点或命令身份未确认，拒绝覆盖，请保留现场。' >&2
      return 13
    fi
    [[ -t 0 && -t 1 ]] || { say '人工试用安装必须在交互式 SSH 终端确认。'; return 7; }
    printf '只%s独立维护程序，不迁移网站。继续？[y/N]：' "$action"
    read -r answer || answer=''
    [[ "$answer" =~ ^[Yy]$ ]] || { say '已取消；正式版不变。'; return 7; }
    for tool in curl sha1sum mktemp bash; do
      command -v "$tool" >/dev/null 2>&1 || { say "缺少 $tool，未安装。" >&2; return 3; }
    done
    file="$(mktemp -t p07-m03-ownertrial-installer.XXXXXXXX)" || return 13
    chmod 0600 "$file"
    if ! curl --proto '=https' --tlsv1.2 -fsSL --retry 1 --max-time 90 \
        "$M03_OWNER_TRIAL_INSTALLER_URL" -o "$file"; then
      rm -f -- "$file"; say '试用安装器下载失败，正式版不变。' >&2; return 4
    fi
    if [[ "$(p07_git_blob_sha1 "$file" 2>/dev/null || true)" != "$M03_OWNER_TRIAL_INSTALLER_BLOB" ]] ||
       ! bash -n "$file"; then
      rm -f -- "$file"; say '试用安装器身份/语法验证失败，拒绝运行。' >&2; return 6
    fi
    if P07_INSTALL_DIR="$M03_OWNER_TRIAL_ROOT" \
    P07_PREVIOUS_DIR="$M03_OWNER_TRIAL_ROOT.previous" \
    P07_BIN_LINK="$M03_OWNER_TRIAL_BIN" \
    P07_M03_EXPECTED_SOURCE="$source_kind" P07_TOOLBOX_PARENT=1 P07_NO_EXEC=1 bash "$file" install; then
      rc=0
    else
      rc=$?
    fi
    rm -f -- "$file"
    [[ $rc -eq 0 ]] || { say '试用包安装失败，请保留现场；正式版不变。' >&2; return "$rc"; }
    m03_verified_owner_trial || { say '试用版安装后身份未通过验证。' >&2; return 13; }
    say '独立维护程序已就绪，正式版本没有替换。'
  fi
  say '运行试用菜单由你手动选择；检测到已有网站/数据库/历史任务应直接停止，不执行迁入。'
  "$M03_OWNER_TRIAL_BIN"
}

run_server_ops() {
  # Keep the default five-slot M03 route bound only to the stable release.
  # The new opt-in Owner Trial lives in a separate guarded menu action,
  # never masquerading as the existing stable module's install/upgrade.
  screen_clear
  ensure_server_ops_current || return $?
  vfops
}


m05_verified_current() {
  local current="$M05_ROOT/current" installed='' link actual_version
  [[ -L "$current" ]] || return 1
  link="$(readlink "$current")"
  [[ "$link" =~ ^releases/([A-Za-z0-9._-]+)$ ]] || return 1
  installed="${BASH_REMATCH[1]}"
  [[ -d "$M05_ROOT/releases/$installed" &&
     ! -L "$M05_ROOT" &&
     ! -L "$M05_ROOT/releases" &&
     ! -L "$M05_ROOT/releases/$installed" ]] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  # Read-only module-own manifest, NOT the Toolbox's hardcoded bootstrap build:
  # a properly upgraded local M05 can continue working without changing M01-M04.
  python3 -B - "$current" "$installed" <<'PY'
import hashlib,json,pathlib,re,sys
root,build=pathlib.Path(sys.argv[1]),sys.argv[2]
try:
    # The "current" symlink was checked by Bash. Never trust a second
    # symlink in the module root, release directory, or any unpacked parent.
    # An undeclared file can otherwise be imported by a verified launcher.
    release=root.parent/"releases"/build
    for owned in (root.parent.parent,root.parent,release.parent,release):
        if owned.is_symlink() or not owned.is_dir():
            raise ValueError("release path")
    manifest=release/"MODULE_MANIFEST.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("manifest")
    data=json.loads(manifest.read_text(encoding="utf-8"))
    if (data.get("schema")!="vf.p07.module-bundle.v1" or
        data.get("module_id")!="P07-M05" or
        data.get("module_build_id")!=build or
        data.get("entrypoint")!="bin/vfops-init-entry" or
        data.get("installation_isolation")!="P07-M05_ONLY"):
        raise ValueError("identity")
    if (root/"MODULE_ID").read_text(encoding="utf-8").strip()!="P07-M05":
        raise ValueError("module")
    if (root/"MODULE_BUILD_ID").read_text(encoding="utf-8").strip()!=build:
        raise ValueError("build")
    files=data.get("files")
    if not isinstance(files,dict) or not 20<=len(files)<=400:
        raise ValueError("files")
    if not {"bin/vfops-init-entry","bin/vfops-init-ui",
            "bin/vfops-init-core","MODULE_ID","MODULE_BUILD_ID"}.issubset(files):
        raise ValueError("expected")
    # Byte identity only covers declared content. Reject undeclared files,
    # directory substitutions and untracked dirs before running --version.
    file_names=set()
    directory_names=set()
    for item in release.rglob("*"):
        rel=item.relative_to(release).as_posix()
        if item.is_symlink():
            raise ValueError("symlink")
        if item.is_dir():
            directory_names.add(rel)
        elif item.is_file():
            file_names.add(rel)
        else:
            raise ValueError("special node")
    expected_dirs={str(parent) for name in files for parent in
                   pathlib.PurePosixPath(name).parents
                   if str(parent)!="."}
    if file_names!=set(files)|{"MODULE_MANIFEST.json"} or directory_names!=expected_dirs:
        raise ValueError("unlisted payload")
    for name,digest in files.items():
        if not isinstance(name,str) or not isinstance(digest,str):
            raise ValueError("types")
        if not re.fullmatch("[a-f0-9]{64}",digest):
            raise ValueError("hash")
        if (name.startswith("/") or "\\" in name or ".." in pathlib.PurePosixPath(name).parts
            or not (name.startswith(("bin/","lib/")) or name in
                    ("VERSION","BUILD_ID","MODULE_ID","MODULE_BUILD_ID"))):
            raise ValueError("path")
        item=release/name
        if item.is_symlink() or not item.is_file():
            raise ValueError("file")
        if hashlib.sha256(item.read_bytes()).hexdigest()!=digest:
            raise ValueError("changed")
except (OSError,UnicodeError,ValueError,TypeError,KeyError,RecursionError):
    raise SystemExit(13)
PY
  [[ "$?" == 0 ]] || return 1
  actual_version="$(NO_COLOR=1 bash "$M05_RUNTIME" --version 2>/dev/null || true)"
  [[ "$actual_version" == "P07-M05 新服务器初始化 $installed" ]]
}


# P07-M05 新服务器初始化 · identity-failure diagnostic and narrowly scoped
# recovery of generated CPython cache ONLY. No foreign runtime overwrite.
m05_try_cache_only_recovery() {
  local helper='' actual='' inspection='' build='' count='' answer='' reason=''
  if [[ "$(id -u)" != "0" ]]; then
    say "${C_RED}P07-M05：身份异常需要 root 只读诊断；没有任何修改。${C_RESET}" >&2
    return 13
  fi
  for cmd in curl python3 mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || return 13
  done
  helper="$(mktemp -t p07-m05-cache-recovery.XXXXXXXX)" || return 13
  chmod 0600 "$helper"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
        --location --max-time 60 "$M05_CACHE_RECOVERY_URL" -o "$helper"; then
    rm -f "$helper"
    say "${C_RED}P07-M05：只读诊断工具无法下载，原模块保持不变。${C_RESET}" >&2
    return 13
  fi
  actual="$(p07_git_blob_sha1 "$helper" 2>/dev/null || true)"
  if [[ "$actual" != "$M05_CACHE_RECOVERY_BLOB" ]]; then
    rm -f "$helper"
    say "${C_RED}P07-M05：诊断工具校验不一致，已安全停止。${C_RESET}" >&2
    return 13
  fi
  if ! inspection="$(python3 -B "$helper" inspect 2>&1)"; then
    rm -f "$helper"
    reason="$(printf '%s\n' "$inspection" | sed -n 's/^P07_M05_REPAIR_REASON=//p' | head -n1)"
    case "$reason" in
      MODULE_CODE_DIGEST_MISMATCH|MODULE_FILE_TYPE_MISMATCH|MODULE_UNLISTED_RUNTIME_FILE|MODULE_UNEXPECTED_SYMLINK)
        say "${C_RED}P07-M05：不是单纯缓存，检测到模块代码/文件异常；拒绝自动修复。${C_RESET}" >&2 ;;
      CURRENT_NOT_MODULE_SYMLINK|CURRENT_LINK_UNSAFE|UNSUPPORTED_LOCAL_BUILD)
        say "${C_RED}P07-M05：版本指针或原版身份未通过验证；不替换旧文件。${C_RESET}" >&2 ;;
      *)
        say "${C_RED}P07-M05：只读诊断不能证明缓存是唯一异常；已停止。${C_RESET}" >&2 ;;
    esac
    [[ -z "$reason" ]] || say "只读诊断代码：$reason"
    return 13
  fi
  if ! grep -Fxq 'P07_M05_REPAIR_STATUS=CACHE_ONLY' <<<"$inspection"; then
    rm -f "$helper"
    say "${C_RED}P07-M05：未检测到可单独恢复的 Python 缓存；仍拒绝覆盖。${C_RESET}" >&2
    return 13
  fi
  build="$(printf '%s\n' "$inspection" | sed -n 's/^P07_M05_REPAIR_BUILD=//p' | head -n1)"
  count="$(printf '%s\n' "$inspection" | sed -n 's/^P07_M05_REPAIR_PYC_COUNT=//p' | head -n1)"
  if [[ ! "$build" =~ ^[A-Za-z0-9._-]+$ || ! "$count" =~ ^[0-9]{1,3}$ ]]; then
    rm -f "$helper"; return 13
  fi
  say "${C_YELLOW}P07-M05：已验证模块源码/清单正确，仅多出 $count 个 Python 自动缓存。${C_RESET}"
  say '可以只将本模块的缓存保存到私有隔离目录，不删除文件、不修改版本指针、不碰网站/数据库。'
  if [[ ! -t 0 || ! -t 1 ]]; then
    rm -f "$helper"
    say '仅在 Owner 的交互式 SSH 终端确认后才允许缓存隔离。'
    return 13
  fi
  printf '确认仅隔离 M05 Python 缓存并重新校验？[y/N]：'
  read -r answer || answer=''
  if [[ ! "$answer" =~ ^[Yy]$ ]]; then
    rm -f "$helper"
    say '已取消；原版本与所有数据未变。'
    return 13
  fi
  if ! python3 -B "$helper" recover --build "$build" \
        --confirm "P07-M05:CACHE:$build"; then
    rm -f "$helper"
    say "${C_RED}P07-M05：缓存隔离未完成；拒绝继续安装/升级。${C_RESET}" >&2
    return 13
  fi
  rm -f "$helper"
  if ! m05_verified_current; then
    say "${C_RED}P07-M05：隔离后完整性检查仍未通过；未运行模块。${C_RESET}" >&2
    return 13
  fi
  say "${C_GREEN}P07-M05：缓存已单独保存，原模块完整性恢复 ✓${C_RESET}"
  return 0
}

ensure_m05_current() {
  local installed='' upgrade_response='' upgrade_from=''
  # Do not turn a cache-only self-rejection into an unlimited overwrite:
  # first verify all declared M05 files byte-for-byte, then Owner may move
  # only generated Python caches aside (no deletion, no other modules).
  if ! m05_verified_current && [[ -e "$M05_ROOT/current" || -L "$M05_ROOT/current" ]]; then
    m05_try_cache_only_recovery || return $?
  fi
  if m05_verified_current; then
    installed="$(readlink "$M05_ROOT/current")"
    case "$installed" in
      "releases/$M05_BUILD_EXPECTED") return 0 ;;
      "releases/$M05_PREVIOUS_OFFICIAL_BUILD")
        say "P07-M05 新服务器初始化：发现官方旧版 $M05_PREVIOUS_OFFICIAL_BUILD，目标为 $M05_BUILD_EXPECTED。"
        if [[ ! -t 0 || ! -t 1 ]]; then say "请在交互式 SSH 中确认升级。"; return 7; fi
        printf "确认仅升级 P07-M05 新服务器初始化？[y/N]："
        read -r upgrade_response || upgrade_response=""
        [[ "$upgrade_response" =~ ^[Yy]$ ]] || return 7
        # Pin the confirmed official predecessor through the download.
        # A concurrent version switch must never be silently overwritten.
        upgrade_from="$M05_PREVIOUS_OFFICIAL_BUILD"
        ;;
      "releases/$M05_UPGRADE_FROM"|"releases/$M05_UPGRADE_FROM2"|"releases/$M05_UPGRADE_FROM3"|"releases/$M05_UPGRADE_FROM4"|"releases/$M05_UPGRADE_FROM5"|"releases/$M05_UPGRADE_FROM6"|"releases/$M05_UPGRADE_FROM7"|"releases/$M05_UPGRADE_FROM8"|"releases/$M05_UPGRADE_FROM9"|"releases/$M05_UPGRADE_FROM10"|"releases/$M05_UPGRADE_FROM11"|"releases/$M05_UPGRADE_FROM12"|"releases/$M05_UPGRADE_FROM13"|"releases/$M05_UPGRADE_FROM14"|"releases/$M05_UPGRADE_FROM15"|"releases/$M05_UPGRADE_FROM16"|"releases/$M05_UPGRADE_FROM17"|"releases/$M05_UPGRADE_FROM18"|"releases/$M05_UPGRADE_FROM19"|"releases/$M05_UPGRADE_FROM20"|"releases/$M05_UPGRADE_FROM21")
        upgrade_from="${installed#releases/}"
        say "${C_CYAN}P07-M05 新服务器初始化：发现已验证的旧版 $upgrade_from。${C_RESET}"
        say "新版 $M05_BUILD_EXPECTED 优化中文菜单与状态提示；已有系统只做无损检查，干净新系统才主动选择数据库并安装。"
        say "仅更新 M05 自己的程序文件；保留旧版本，可回滚。不执行系统更新、Swap 补齐或 CloudPanel 安装。"
        if [[ ! -t 0 || ! -t 1 ]]; then
          say "${C_YELLOW}升级需要本人在交互式终端确认；本次不变更。${C_RESET}"
          return 7
        fi
        printf '确认仅升级 P07-M05 新服务器初始化？[y/N]：'
        read -r upgrade_response || upgrade_response=''
        if [[ ! "$upgrade_response" =~ ^[Yy]$ ]]; then
          say '未确认 M05 升级；旧版程序和其它模块保持不变。'
          return 7
        fi
        ;;
      *)
        say "${C_RED}P07-M05 新服务器初始化：当前已安装版本不在此次经验证的升级来源内，拒绝自动覆盖。${C_RESET}" >&2
        return 13 ;;
    esac
  elif [[ -e "$M05_ROOT/current" || -L "$M05_ROOT/current" ]]; then
    say "${C_RED}P07-M05 新服务器初始化：已有模块身份或文件异常，拒绝覆盖/回退。${C_RESET}" >&2
    return 13
  fi
  if [[ -z "$M05_BUNDLE_URL" || -z "$M05_BUNDLE_SHA256" ]]; then
    say "${C_YELLOW}P07-M05 新服务器初始化：正式安装包地址或哈希缺失，已安全停止；其他模块不受影响。${C_RESET}"
    return 7
  fi
  [[ "$M05_BUNDLE_URL" == https://* &&
     "$M05_BUNDLE_SHA256" =~ ^[a-f0-9]{64}$ ]] || return 13
  if [[ "$(id -u)" != "0" ]]; then
    say "${C_RED}P07-M05 新服务器初始化：首次独立安装需要 root。${C_RESET}" >&2
    return 3
  fi
  for tool in curl sha256sum sha1sum python3 mktemp; do
    command -v "$tool" >/dev/null 2>&1 || {
      say "${C_RED}P07-M05 新服务器初始化：缺少 $tool，其他模块未操作。${C_RESET}" >&2
      return 3
    }
  done
  local bundle installer actual rc
  bundle="$(mktemp -t p07-m05-package.XXXXXXXX)" || return 13
  installer="$(mktemp -t p07-m05-installer.XXXXXXXX)" || { rm -f "$bundle"; return 13; }
  chmod 0600 "$bundle" "$installer"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 90 \
        "$M05_BUNDLE_URL" -o "$bundle"; then
    rm -f "$bundle" "$installer"; return 4
  fi
  actual="$(sha256_file "$bundle" 2>/dev/null || true)"
  if [[ "$actual" != "$M05_BUNDLE_SHA256" ]]; then
    rm -f "$bundle" "$installer"; return 6
  fi
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 60 \
        "$M05_INSTALLER_URL" -o "$installer"; then
    rm -f "$bundle" "$installer"; return 4
  fi
  actual="$(p07_git_blob_sha1 "$installer" 2>/dev/null || true)"
  if [[ "$actual" != "$M05_INSTALLER_BLOB" ]]; then
    rm -f "$bundle" "$installer"; return 6
  fi
  if [[ -n "$upgrade_from" ]]; then
    if ! m05_verified_current || [[ "$(readlink "$M05_ROOT/current")" != "releases/$upgrade_from" ]]; then
      rm -f "$bundle" "$installer"
      say "${C_RED}P07-M05：下载期间已安装版本发生变化，为安全已停止。${C_RESET}" >&2
      return 13
    fi
  fi
  set +e
  python3 -B "$installer" install "$bundle" "$M05_BUNDLE_SHA256"
  rc=$?
  set -e
  rm -f "$bundle" "$installer"
  [[ "$rc" -eq 0 ]] || return "$rc"
  m05_verified_current || return 13
}

run_server_init() {
  screen_clear
  # Independent artifact only: must not install M03/M04 or provision CloudPanel
  # until the user actually chooses operations inside the M05 menu.
  ensure_m05_current || return $?
  bash "$M05_RUNTIME" menu
}

# Independent explicit operations. Never implicitly run these during startup,
# and never accept a private ZIP URL as public distribution.
p07_owned_helper() {
  local module="${1:-}" source="${2:-}" identity="${3:-}" kind="${4:-}" verb="${5:-}" build="${6:-}" confirm="${7:-}"
  local tmp actual rc
  [[ "$module" =~ ^P07-M0[145]$ &&
     "$confirm" == "$module:$build" &&
     "$build" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ &&
     "$source" == https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/* &&
     "$identity" =~ ^[a-f0-9]{40}$ &&
     "$verb" == rollback &&
     "$(id -u)" == 0 ]] || return 13
  case "$module:$kind" in
    P07-M01:bash|P07-M04:bash|P07-M01:python3|P07-M04:python3|P07-M05:python3) ;;
    *) return 13 ;;
  esac
  for cmd in curl sha1sum mktemp; do command -v "$cmd" >/dev/null 2>&1 || return 3; done
  [[ "$kind" != python3 ]] || command -v python3 >/dev/null 2>&1 || return 3
  tmp="$(mktemp -t p07-module-own-helper.XXXXXXXX)" || return 13
  chmod 0600 "$tmp"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 60 \
       "$source" -o "$tmp"; then
    rm -f -- "$tmp"; return 4
  fi
  actual="$(p07_git_blob_sha1 "$tmp" 2>/dev/null || true)"
  if [[ "$actual" != "$identity" ]]; then
    rm -f -- "$tmp"
    say "${C_RED}$module：独立恢复器来源校验失败，未操作任何模块。${C_RESET}" >&2
    return 6
  fi
  set +e
  if [[ "$kind" == python3 ]]; then
    if [[ "$module" == P07-M05 ]]; then
      python3 -B "$tmp" rollback "$build" --confirm "$confirm"
    else
      python3 -B "$tmp" "$module" rollback "$build" --confirm "$confirm"
    fi
  else
    bash "$tmp" rollback "$build" "$confirm"
  fi
  rc=$?
  set -e
  rm -f -- "$tmp"
  [[ "$rc" -eq 0 ]] || return "$rc"
  case "$module" in
    P07-M01) m01_verified_current ;;
    P07-M04) m04_verified_current ;;
    P07-M05) m05_verified_current ;;
  esac || return 13
}

# Manually chosen local M05 Owner Trial ZIP: no auto-publication or CloudPanel.
# Confirm SHA-256 explicitly; only install/update the M05 runtime files.
install_m05_local_candidate() {
  local archive="${1:-}" checksum="${2:-}" confirmation="${3:-}" tmp actual rc
  [[ "$(id -u)" == 0 &&
     "$archive" == /* && -f "$archive" && ! -L "$archive" &&
     "$archive" != *"/../"* && "$archive" != *"/./"* &&
     "$checksum" =~ ^[a-f0-9]{64}$ &&
     "$confirmation" == "P07-M05:INSTALL:$checksum" ]] || return 13
  for cmd in curl sha1sum sha256sum mktemp python3; do
    command -v "$cmd" >/dev/null 2>&1 || return 3
  done
  # Exclude all module runtime trees and the existing website runtime,
  # including aliases via parent symlinks (canonical path must be identical).
  local canonical
  canonical="$(realpath -e -- "$archive" 2>/dev/null || true)"
  [[ "$canonical" == "$archive" &&
     "$archive" != /opt/vfops-modules/* &&
     "$archive" != /opt/vf-server-ops/* &&
     "$archive" != /opt/vf-server-ops.previous/* ]] || return 13
  if ! m05_verified_current && [[ -e "$M05_ROOT/current" || -L "$M05_ROOT/current" ]]; then
    say "${C_RED}P07-M05 新服务器初始化：已有运行时身份异常，拒绝覆盖。${C_RESET}" >&2
    return 13
  fi
  actual="$(sha256_file "$archive" 2>/dev/null || true)"
  [[ "$actual" == "$checksum" ]] || {
    say "${C_RED}P07-M05 新服务器初始化：本地 ZIP SHA-256 不匹配；未执行安装。${C_RESET}" >&2
    return 6
  }
  tmp="$(mktemp -t p07-m05-local-installer.XXXXXXXX)" || return 13
  chmod 0600 "$tmp"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 60 \
       "$M05_INSTALLER_URL" -o "$tmp"; then
    rm -f -- "$tmp"; return 4
  fi
  actual="$(p07_git_blob_sha1 "$tmp" 2>/dev/null || true)"
  if [[ "$actual" != "$M05_INSTALLER_BLOB" ]]; then
    rm -f -- "$tmp"
    say "${C_RED}P07-M05 新服务器初始化：独立原子安装器校验失败。${C_RESET}" >&2
    return 6
  fi
  set +e
  python3 -B "$tmp" install "$archive" "$checksum"
  rc=$?
  set -e
  rm -f -- "$tmp"
  [[ "$rc" -eq 0 ]] || return "$rc"
  m05_verified_current || return 13
  say "${C_GREEN}P07-M05 新服务器初始化：仅本模块本地候选安装通过；不等于正式发布或 CloudPanel 已初始化。${C_RESET}"
}

# P07-M05 新服务器初始化: an Owner-supplied ONE-FILE private trial.
# No Git/token, no public URL, no separate installer, no CloudPanel apply.
# The private executable is copied into a root-owned 0600 temporary file,
# verified against the immutable owner-trial hash, then executed ONLY for
# the independent M05 runtime install. Not an automatic Toolbox upgrade.
install_m05_offline_trial() {
  local archive="${1:-}" confirmation="${2:-}" canonical tmp actual rc
  [[ "$(id -u)" == 0 &&
     "$confirmation" == "P07-M05:INSTALL" &&
     "$archive" == /* && -f "$archive" && ! -L "$archive" &&
     "$M05_OFFLINE_TRIAL_SHA256" =~ ^[a-f0-9]{64}$ ]] || return 13
  for cmd in realpath cp sha256sum mktemp python3; do
    command -v "$cmd" >/dev/null 2>&1 || return 3
  done
  canonical="$(realpath -e -- "$archive" 2>/dev/null || true)"
  [[ "$canonical" == "$archive" &&
     "$canonical" != /opt/vfops-modules/* &&
     "$canonical" != /opt/vf-server-ops/* &&
     "$canonical" != /opt/vf-server-ops.previous/* &&
     ! -L /opt/vfops-modules && ! -L "$M05_ROOT" ]] || return 13
  if ! m05_verified_current && [[ -e "$M05_ROOT/current" || -L "$M05_ROOT/current" ]]; then
    say "${C_RED}P07-M05 新服务器初始化：已有模块校验异常，拒绝覆盖。${C_RESET}" >&2
    return 13
  fi
  tmp="$(mktemp -t p07-m05-one-file.XXXXXXXX)" || return 13
  chmod 0600 "$tmp"
  if ! cp -- "$archive" "$tmp"; then rm -f -- "$tmp"; return 13; fi
  actual="$(sha256_file "$tmp" 2>/dev/null || true)"
  if [[ "$actual" != "$M05_OFFLINE_TRIAL_SHA256" ]]; then
    rm -f -- "$tmp"
    say "${C_RED}P07-M05 新服务器初始化：私有单文件哈希不匹配；没有安装。${C_RESET}" >&2
    return 6
  fi
  set +e
  bash "$tmp" --verify-only >/dev/null
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then rm -f -- "$tmp"; return 13; fi
  set +e
  bash "$tmp" --install-only
  rc=$?
  set -e
  rm -f -- "$tmp"
  [[ "$rc" -eq 0 ]] || return "$rc"
  m05_verified_current || return 13
  say "${C_GREEN}P07-M05 新服务器初始化：仅独立模块试用运行时已安装；CloudPanel 未自动初始化。${C_RESET}"
}

p07_git_blob_sha1() {
  local file="$1" bytes
  bytes="$(wc -c < "$file" | tr -d '[:space:]')"
  { printf 'blob %s\0' "$bytes"; cat "$file"; } | sha1sum | awk '{print $1}'
}

m04_verified_current() {
  local current="$M04_ROOT/current" root="$M04_ROOT/current"
  local link installed='' name expected count=0 actual version contract
  [[ -L "$current" ]] || return 1
  link="$(readlink "$current")"
  [[ "$link" =~ ^releases/([A-Za-z0-9._-]+)$ ]] || return 1
  installed="${BASH_REMATCH[1]}"
  [[ -f "$root/MANIFEST.gitblob" && ! -L "$root/MANIFEST.gitblob" &&
     -f "$root/VERSION" && ! -L "$root/VERSION" &&
     -f "$M04_RUNTIME" && ! -L "$M04_RUNTIME" ]] || return 1
  [[ "$(cat "$root/VERSION")" == "$installed" ]] || return 1
  # The bootstrapped rc83 retains the exact public Git blob pin.
  local expected_ui='' expected_manifest=''
  case "$installed" in
    "$M04_BOOTSTRAP_BUILD")
      expected_ui="$M04_BOOTSTRAP_UI_BLOB"
      expected_manifest="$M04_BOOTSTRAP_MANIFEST_BLOB" ;;
    "$M04_PREVIOUS_BUILD")
      expected_ui="$M04_PREVIOUS_UI_BLOB"
      expected_manifest="$M04_PREVIOUS_MANIFEST_BLOB" ;;
    "$M04_LEGACY3_BUILD")
      expected_ui="$M04_LEGACY3_UI_BLOB"
      expected_manifest="$M04_LEGACY3_MANIFEST_BLOB" ;;
    "$M04_LEGACY2_BUILD")
      expected_ui="$M04_LEGACY2_UI_BLOB"
      expected_manifest="$M04_LEGACY2_MANIFEST_BLOB" ;;
    "$M04_BUILD_EXPECTED")
      expected_ui="$M04_UI_BLOB"
      expected_manifest="$M04_TARGET_MANIFEST_BLOB" ;;
    *) return 1 ;;
  esac
  [[ "$(p07_git_blob_sha1 "$M04_RUNTIME" 2>/dev/null || true)" == "$expected_ui" &&
     "$(p07_git_blob_sha1 "$root/MANIFEST.gitblob" 2>/dev/null || true)" == "$expected_manifest" ]] || return 1
  declare -A seen=()
  while read -r expected name; do
    [[ -n "$expected" && -n "$name" ]] || continue
    [[ "$expected" =~ ^[0-9a-f]{40}$ ]] || return 1
    [[ "$name" =~ ^(lib/)?[A-Za-z0-9._-]+$ &&
       "$name" != '.' && "$name" != '..' ]] || return 1
    [[ ! -v seen[$name] ]] || return 1
    seen[$name]=1
    [[ -f "$root/$name" && ! -L "$root/$name" ]] || return 1
    actual="$(p07_git_blob_sha1 "$root/$name" 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] || return 1
    count=$((count + 1))
    [[ "$count" -le 128 ]] || return 1
  done < "$root/MANIFEST.gitblob"
  [[ "$count" -ge 20 ]] || return 1
  version="$(NO_COLOR=1 bash "$M04_RUNTIME" --version 2>/dev/null || true)"
  contract="$(NO_COLOR=1 bash "$M04_RUNTIME" --ui-contract 2>/dev/null || true)"
  [[ "$version" == "服务器维护与安全 $installed" &&
     "$contract" == "P07_BEGINNER_ZH_V1" ]]
}

ensure_m04_current() {
  p07_three_ux_route P07-M04
}

run_system_care() {
  screen_clear
  ensure_m04_current || return $?
  bash "$M04_RUNTIME" menu
}

# Independent official UX route for M01/M02/M04. Download verified immutable
# Python gate only after Owner chooses that module, never during menu startup.
# This uses the same publicly tested SHA-pinned atomic installer for all three.
p07_three_ux_route() {
  local module="$1" script="" digest="" rc=0
  case "$module" in P07-M01|P07-M02|P07-M04) ;; *) return 13 ;; esac
  for cmd in curl sha1sum python3 mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || { say "$module：缺少 $cmd，未执行操作。" >&2; return 3; }
  done
  script="$(mktemp -t p07-three-ux-owner-route.XXXXXXXX)" || return 13
  chmod 0600 "$script"
  if ! curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
      --location --max-time 60 "$P07_THREE_ROUTE_URL" -o "$script"; then
    rm -f "$script"
    say "$module：官方升级入口无法下载；原模块保持不变。" >&2
    return 4
  fi
  digest="$(p07_git_blob_sha1 "$script" 2>/dev/null || true)"
  if [[ "$digest" != "$P07_THREE_ROUTE_BLOB" ]]; then
    rm -f "$script"
    say "$module：官方升级入口身份不符，已停止。" >&2
    return 6
  fi
  set +e
  python3 -B "$script" "$module"
  rc=$?
  set -e
  rm -f "$script"
  return "$rc"
}

# Read-only reporting only. No module installers/CLI are executed and no
# version directories are modified. Plain output also supports Owner SSH.
modules_status_readonly() {
  local slot display installed link marker
  printf '五模块本机版本（只读，未证明业务功能和制品完整性）\n'
  for slot in m01 m02 m03 m04 m05; do
    case "$slot" in
      m01) display="P07-M01 网络代理节点（V2Ray）"; installed="$M01_ROOT/current" ;;
      m02) display="P07-M02 服务器性能检测（VPS 验机）"; installed="$M02_ROOT/current" ;;
      m03) display="P07-M03 网站与数据"; installed="/opt/vf-server-ops" ;;
      m04) display="P07-M04 服务器维护与安全"; installed="$M04_ROOT/current" ;;
      m05) display="P07-M05 新服务器初始化"; installed="$M05_ROOT/current" ;;
    esac
    if [[ "$slot" == "m03" ]]; then
      if [[ -f "$installed/BUILD_ID" && ! -L "$installed/BUILD_ID" ]]; then
        IFS= read -r marker < "$installed/BUILD_ID" || marker=""
        [[ "$marker" =~ ^[A-Za-z0-9._-]+$ ]] || marker="身份异常"
      else
        marker="未安装"
      fi
    elif [[ -L "$installed" ]]; then
      link="$(readlink "$installed")"
      if [[ "$link" =~ ^releases/([A-Za-z0-9._-]+)$ && -d "$installed" && ! -L "$installed/BUILD_ID" ]]; then
        marker="${BASH_REMATCH[1]}"
      else
        marker="身份异常"
      fi
    elif [[ -e "$installed" ]]; then
      marker="身份异常"
    else
      marker="未安装"
    fi
    printf '%s：%s\n' "$display" "$marker"
  done
}

show_module_issue() {
  local module="${1:-当前模块}"
  say "${C_YELLOW}未完成 · ${module} 操作已返回。${C_RESET}"
  say "${C_GRAY}请查看上方原因；不自动重试或执行其他模块。${C_RESET}"
}
main_menu() {
  local choice rc
  while true; do
    show_menu
    printf '请选择 [0-5]：'
    read -r choice || return 0
    case "$choice" in
      1)
        set +e
        ( run_network_node )
        rc=$?
        set -e
        [[ $rc -eq 0 ]] || { show_module_issue '网络代理节点'; pause_menu; }
        ;;
      2)
        set +e
        ( run_vps_audit )
        rc=$?
        set -e
        [[ $rc -eq 0 ]] || show_module_issue '服务器性能检测'
        pause_menu
        ;;
      3)
        screen_clear
        show_header
        say 'P07-M03 网站与数据'
        say "  1. 进入正式版（$VF_SERVER_OPS_BUILD_EXPECTED）"
        say "  2. 独立维护版（$M03_OWNER_TRIAL_BUILD；可升级 RC3）"
        say '  0. 返回'
        say '只在选定操作后下载安装；试用版没有完成迁移验收。'
        printf '请选择 [0-2]：'
        local m03_choice=''
        read -r m03_choice || return 0
        case "$m03_choice" in
          1)
            set +e
            ( run_server_ops )
            rc=$?
            set -e
            ;;
          2)
            set +e
            ( run_m03_owner_trial )
            rc=$?
            set -e
            ;;
          0) continue ;;
          *) say '无效选择，未修改服务器。'; rc=7 ;;
        esac
        [[ $rc -eq 0 ]] || { show_module_issue '网站与数据'; pause_menu; }
        ;;
      4)
        set +e
        ( run_system_care )
        rc=$?
        set -e
        [[ $rc -eq 0 ]] || { show_module_issue '服务器维护与安全'; pause_menu; }
        ;;
      5)
        set +e
        ( run_server_init )
        rc=$?
        set -e
        [[ $rc -eq 0 ]] || { show_module_issue '新服务器初始化'; pause_menu; }
        ;;
      0) return 0 ;;
      "") continue ;; # Extra Enter after a returned sub-menu is not a bad choice.
      *) say "${C_YELLOW}⚠ 无效选择，请输入 0-5。${C_RESET}" ;;
    esac
  done
}

case "${1:-}" in
  --rollback-m01)
    [[ "$#" == 3 ]] || exit 13
    if [[ "$2" == "$M01_BOOTSTRAP_BUILD" ]]; then
      p07_owned_helper P07-M01 "https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/adf4d8cc0db69255fb4a6aff58857561a0652bf6/installers/p07-vf-node-independent-rc13.sh" "8313adef7dd235b645fc815a7bded933fc289f82" bash rollback "$2" "$3"
    else
      p07_owned_helper P07-M01 "$M01_INSTALLER_URL" "$M01_INSTALLER_BLOB" python3 rollback "$2" "$3"
    fi ;;

  --rollback-m02) [[ "$#" == 3 ]] || exit 13; rollback_m02_current "$2" "$3" ;;
  --rollback-m03) [[ "$#" == 3 ]] || exit 13; rollback_m03_previous "$2" "$3" ;;
  --rollback-m04)
    [[ "$#" == 3 ]] || exit 13
    if [[ "$2" == "$M04_BOOTSTRAP_BUILD" ]]; then
      p07_owned_helper P07-M04 "https://raw.githubusercontent.com/llhzx2018/core-free-runner-public/75c7336b8467114f8bc3396dc06144e48275a39a/installers/p07-system-care-rc83-isolated.sh" "d39cef5d0915a99753d688f10fb1dbe74c0dac98" bash rollback "$2" "$3"
    else
      p07_owned_helper P07-M04 "$M04_INSTALLER_URL" "$M04_INSTALLER_BLOB" python3 rollback "$2" "$3"
    fi ;;

  --rollback-m05) [[ "$#" == 3 ]] || exit 13; p07_owned_helper P07-M05 "$M05_INSTALLER_URL" "$M05_INSTALLER_BLOB" python3 rollback "$2" "$3" ;;
  --install-m05-local) [[ "$#" == 4 ]] || exit 13; install_m05_local_candidate "$2" "$3" "$4" ;;
  --install-m05-offline) [[ "$#" == 3 ]] || exit 13; install_m05_offline_trial "$2" "$3" ;;
  --modules) modules_status_readonly ;;
  --check-m03)
    # Read-only exact-manifest proof; never executes unverified installed code.
    if m03_verified_current; then
      printf 'P07-M03 网站与数据：已验证 %s（未修改系统）\n' "$(cat /opt/vf-server-ops/BUILD_ID)"
    else
      printf 'P07-M03 网站与数据：现有程序身份或运行入口未通过验证；没有覆盖或升级。\n' >&2
      exit 13
    fi ;;
  --version|-V) printf '服务器工具箱 %s\n' "$VERSION" ;;
  --help|-h)
    cat <<EOF
服务器工具箱 ${VERSION}

用法：
  p07-toolbox

1. 网络代理节点          V2Ray代理   ${VF_NODE_PUBLIC}
2. 服务器性能检测        VPS验机     ${VPS_AUDIT_PUBLIC}
3. 网站与数据            网站/数据库/备份  ${VF_SERVER_OPS_PUBLIC}
4. 服务器维护与安全      更新/清理/安全    ${SYSTEM_CARE_PUBLIC}
5. 新服务器初始化        空机安装/现有环境检查  V0.1.0（独立模块）

说明：五模块独立安装和升级；仅选择本模块才按需下载核验发行资产。
P07-M05 检查旧面板/容器/软件残留；非干净空机不会自动安装或清空业务。
恢复既存的独立模块：
  --rollback-m01 <版本> <P07-M01:版本>
  --rollback-m02 <版本> <P07-M02:版本>
  --rollback-m03 <版本> <P07-M03:版本>
  --rollback-m04 <版本> <P07-M04:版本>
  --rollback-m05 <版本> <P07-M05:版本>
M05 私有单文件试用安装（无 Git/Token/网络/额外安装器，不会初始化 CloudPanel）：
  --install-m05-offline <RUN绝对路径> <P07-M05:INSTALL>
M05 本地 ZIP 手动验证安装（可能需要在线取得安装器）：
  --install-m05-local <ZIP绝对路径> <SHA-256> <P07-M05:INSTALL:SHA-256>
五模块正式公共版已发布；在已有业务服务器操作前先备份，迁移和 DNS 仍由 Owner 独立决定。
EOF
    ;;
  "")
    if [[ -t 0 && -t 1 ]]; then main_menu; else printf '错误：服务器工具箱主菜单需要交互式终端。\n' >&2; exit 2; fi
    ;;
  *) printf '错误：未知参数：%s\n' "$1" >&2; exit 2 ;;
esac
