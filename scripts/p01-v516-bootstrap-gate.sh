#!/usr/bin/env bash
# Existing reviewed-self-upgrade entry: real v516 install + CLI bootstrap proof.
# No package build, Release write, channel activation, or Production operation.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="/tmp/p01-maintenance-gate"
REL="${VF_TEST_REL:?}"
CANDIDATE="${VF_TEST_CANDIDATE:?}"
PROFILE="${VF_TEST_PROFILE_FILE:?}"
STAGE="${VF_TEST_STAGE:?}"
SOURCE_VERSION="${VF_TEST_SOURCE_VERSION:?}"
BOOTSTRAP="$CANDIDATE/scripts/p01_v516_repository_id_bootstrap.php"
FULL="$REL/VF-Start-V2.47.516-FULL.zip"
UPDATE="$REL/VF_Start_V2.47.516_UPDATE.zip"
PHASE=INPUT
mkdir -p "$WORK"

fail() {
  printf 'P01_V516_STOP=%s\n' "$1"
  printf 'P01_V516_FAIL_PHASE=%s\n' "$PHASE"
  exit 1
}
trap 'rc=$?; if [ "$rc" -ne 0 ]; then printf "P01_V516_STOP=GATE_FAILURE\n"; printf "P01_V516_FAIL_PHASE=%s\n" "$PHASE"; fi' ERR

test "$SOURCE_VERSION" = "2.47.516"
test -d "$REL" && test ! -L "$REL"
test -d "$CANDIDATE" && test ! -L "$CANDIDATE"
test -f "$PROFILE" && test ! -L "$PROFILE"
test -n "${VF_PRIVATE_READ_TOKEN:-}"
test "$(git -C "$CANDIDATE" rev-parse HEAD)" = "da7d71e2a02f861e6015da2edad4ba736f9e2a9d"
test "$(git -C "$CANDIDATE" rev-parse 'HEAD^{tree}')" = "caca31bb5870a29702882e3b6376ade8431eabda"
test "$(git -C "$CANDIDATE" rev-parse HEAD:scripts/p01_v516_repository_id_bootstrap.php)" = "81ac7bb17817013cc0029fd8ecfe1edc995fab37"
test "$(git -C "$CANDIDATE" rev-parse HEAD:tests/fixtures/v516/P01-516-518.json)" = "42148ce264423b235c33a5d69d56a9627844213a"
test -z "$(git -C "$CANDIDATE" status --porcelain)"
test "$(stat -c %s "$FULL")" = "1874648"
test "$(sha256sum "$FULL" | cut -d' ' -f1)" = "016edb85c7cfa48bf939d69fce1f0925f6f50647fded286a5b6df3789ca580ce"
test "$(stat -c %s "$UPDATE")" = "4058614"
test "$(sha256sum "$UPDATE" | cut -d' ' -f1)" = "962a3b084b5bf2294baa092bb1098b6ea8f52b999bf24dcb92a0064ddad325a8"
echo P01_V516_FULL_BYTES=PASS

python3 - "$PROFILE" <<'PY'
import json,sys
p=json.load(open(sys.argv[1],encoding="utf-8"))
assert p["source_version"]=="2.47.516"
assert p["source"]=="ab49e83c4715cc9246c4333679fc5388e554cc98"
assert p["source_tree"]=="20820cabb6c018e7e2f34bfa04dcc7e604835de3"
assert p["target_sha"]=="da7d71e2a02f861e6015da2edad4ba736f9e2a9d"
assert p["target_tree"]=="caca31bb5870a29702882e3b6376ade8431eabda"
assert p["full"]["id"]==766156722 and p["full"]["bytes"]==1874648
assert p["full"]["sha256"]=="016edb85c7cfa48bf939d69fce1f0925f6f50647fded286a5b6df3789ca580ce"
assert p["update"]["id"]==766156724 and p["update"]["bytes"]==4058614
assert p["update"]["sha256"]=="962a3b084b5bf2294baa092bb1098b6ea8f52b999bf24dcb92a0064ddad325a8"
assert p["v518"]["release_id"]==471118150 and p["v518"]["asset_id"]==840603822
assert p["manifest_fixture_blob"]=="42148ce264423b235c33a5d69d56a9627844213a"
PY

PHASE=BOOTSTRAP_SELF_TEST
php -l "$BOOTSTRAP" >/dev/null
php "$BOOTSTRAP" --self-test >"$WORK/bootstrap-self-test.log" 2>&1 || {
  grep -E '^P01_V516_REPOSITORY_ID_BOOTSTRAP=BLOCKED:[A-Z0-9_]+' "$WORK/bootstrap-self-test.log" || true
  fail BOOTSTRAP_SELF_TEST
}
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP_SELF_TEST_PASS" "$WORK/bootstrap-self-test.log"
echo P01_V516_BOOTSTRAP_SELF_TEST=PASS

install_full() {
  local zip="$1" root="$2" port="$3" title="$4"
  local cookie="/tmp/cookie-$port.txt"
  rm -rf "$root" "$cookie"
  mkdir -p "$root"
  unzip -q "$zip" -d "$root"
  (
    cd "$root"
    php -S 127.0.0.1:"$port" -t . >"/tmp/server-$port.log" 2>&1 &
    echo $! >"/tmp/server-$port.pid"
  )
  local pid
  pid="$(cat "/tmp/server-$port.pid")"
  trap 'kill "$pid" >/dev/null 2>&1 || true' RETURN
  for _ in $(seq 1 50); do
    if curl -fsS -c "$cookie" -b "$cookie" "http://127.0.0.1:$port/setup.php" -o "/tmp/setup-$port.html"; then break; fi
    sleep 1
  done
  local csrf
  csrf="$(python3 - "/tmp/setup-$port.html" <<'PY'
import re,sys
text=open(sys.argv[1],encoding="utf-8").read()
m=re.search(r'name="setup_csrf"\s+value="([^"]+)"',text)
assert m
print(m.group(1))
PY
)"
  local pass="ReleaseGate!$port"
  curl -fsS -c "$cookie" -b "$cookie" -X POST "http://127.0.0.1:$port/setup.php" \
    --data-urlencode "setup_csrf=$csrf" \
    --data-urlencode "site_title=$title" \
    --data-urlencode "admin_password=$pass" \
    --data-urlencode "admin_password_confirm=$pass" \
    -o "/tmp/setup-post-$port.html"
  (cd "$root" && php cli/verify.php) | tee "/tmp/verify-$port.txt"
  grep -Fx 'VERIFY_PASS=YES' "/tmp/verify-$port.txt"
  local revisit
  revisit="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/setup.php")"
  test "$revisit" = 302
  local body status
  body="$(php -r 'echo json_encode(["password"=>$argv[1]], JSON_UNESCAPED_SLASHES);' "$pass")"
  status="$(curl -sS -c "$cookie" -b "$cookie" -o "/tmp/login-$port.json" -w '%{http_code}' -H 'Content-Type: application/json' --data "$body" "http://127.0.0.1:$port/api.php?action=login")"
  test "$status" = 200
  grep -Fq '"ok":true' "/tmp/login-$port.json"
  kill "$pid" >/dev/null 2>&1 || true
  trap - RETURN
}

create_sentinel() {
  local site="$1" idfile="$2" label="$3"
  cat >"$WORK/sentinel.php" <<'PHP'
<?php
declare(strict_types=1);
require $argv[1] . '/app/bootstrap.php';
$repo=new VfRepository(vf_db());
$cat=$repo->createCategory(['name'=>'Bootstrap Sentinel','description'=>'','icon'=>'','is_private'=>1,'sort_order'=>0]);
$link=$repo->saveLink(null,['surface'=>'start','category_id'=>$cat,'title'=>$argv[2],'url'=>'https://example.invalid/p01-v516-bootstrap','description'=>'must survive bootstrap and recovery','tags'=>['p01-v516-bootstrap'],'is_private'=>1,'is_pending'=>0]);
file_put_contents($argv[3],(string)$link['id']);
PHP
  php "$WORK/sentinel.php" "$site" "$label" "$idfile"
}

snapshot_db() {
  local site="$1" output="$2"
  php -r 'require $argv[2]; require $argv[1]."/app/bootstrap.php"; echo json_encode(p01b_db_snapshot(vf_db()), JSON_UNESCAPED_SLASHES);' \
    "$site" "$BOOTSTRAP" >"$output"
}

compare_snapshots() {
  python3 - "$1" "$2" <<'PY'
import json,sys
a=json.load(open(sys.argv[1],encoding="utf-8"))
b=json.load(open(sys.argv[2],encoding="utf-8"))
assert a==b
assert a["integrity"]=="ok" and a["foreign_key_errors"]==0
PY
}

verify_sentinel() {
  local site="$1" idfile="$2" title="$3"
  php -r 'require $argv[1]."/app/bootstrap.php"; $id=(int)trim(file_get_contents($argv[2])); $s=vf_db()->prepare("SELECT title,is_private FROM links WHERE id=?"); $s->execute([$id]); $r=$s->fetch(PDO::FETCH_ASSOC); if(!$r||$r["title"]!==$argv[3]||(int)$r["is_private"]!==1) exit(1); echo "SENTINEL_PRESERVED\n";' \
    "$site" "$idfile" "$title" >/dev/null
}

verify_cli() {
  (cd "$1" && php cli/verify.php) | grep -Fx 'VERIFY_PASS=YES' >/dev/null
}

verify_new_payload() {
  local site="$1"
  test "$(git hash-object "$site/app/CoreUpdates/RepositoryIdentity.php")" = "07a30f845a70a53c1b1e9b19827f925392b6c542"
  test "$(git hash-object "$site/app/CoreUpdates/GitHubMajorReleaseMethods.php")" = "e477c9e94660bfba38e2412994e6275aaf27a061"
  test "$(git hash-object "$site/app/CoreUpdates/GitHubClient.php")" = "13c8f43f545561c9f7943d03da89d6e86caa200b"
  test "$(git hash-object "$site/app/CoreUpdates/UpdateCore.php")" = "95cd243cd750321639272d20865e7552cb6b67f0"
}

verify_original_payload() {
  local site="$1"
  test "$(git hash-object "$site/app/CoreUpdates/GitHubClient.php")" = "05b46fc81de2aaea2de5845703c9b44162f3924f"
  test "$(git hash-object "$site/app/CoreUpdates/GitHubMajorReleaseMethods.php")" = "578b7e2d06cffd4c3552cc11a8e6af74e32d19a9"
  test "$(git hash-object "$site/app/CoreUpdates/UpdateCore.php")" = "95cd243cd750321639272d20865e7552cb6b67f0"
  test ! -e "$site/app/CoreUpdates/RepositoryIdentity.php"
  test "$(tr -d '\r\n ' < "$site/VERSION.txt")" = "2.47.516"
}

PHASE=SUCCESS_SITE_INSTALL
SUCCESS_SITE="$WORK/success-site"
SUCCESS_ID="$WORK/success-sentinel-id.txt"
install_full "$FULL" "$SUCCESS_SITE" 18512 "P01 v2.47.516 Bootstrap Acceptance"
test "$(tr -d '\r\n ' < "$SUCCESS_SITE/VERSION.txt")" = "2.47.516"
create_sentinel "$SUCCESS_SITE" "$SUCCESS_ID" "P01 v516 Bootstrap Sentinel"
snapshot_db "$SUCCESS_SITE" "$WORK/success-before.json"

PHASE=SUCCESS_BOOTSTRAP_APPLY
php "$BOOTSTRAP" inspect --site="$SUCCESS_SITE" >"$WORK/success-inspect-ready.log" 2>&1 || fail BOOTSTRAP_INSPECT_READY
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=READY" "$WORK/success-inspect-ready.log" || fail BOOTSTRAP_NOT_READY
php "$BOOTSTRAP" apply --site="$SUCCESS_SITE" --confirm=I_APPROVE_P01_V516_REPOSITORY_ID_BOOTSTRAP >"$WORK/success-apply.log" 2>&1 || {
  grep -E '^P01_V516_REPOSITORY_ID_BOOTSTRAP=BLOCKED:[A-Z0-9_]+' "$WORK/success-apply.log" || true
  fail BOOTSTRAP_APPLY
}
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=APPLIED" "$WORK/success-apply.log" || fail BOOTSTRAP_APPLY_MARKER
grep -Fxq "P01_V516_PROTECTED_BACKUP=PASS" "$WORK/success-apply.log" || fail PROTECTED_BACKUP
verify_new_payload "$SUCCESS_SITE"
php "$BOOTSTRAP" inspect --site="$SUCCESS_SITE" >"$WORK/success-inspect-applied.log" 2>&1
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=APPLIED" "$WORK/success-inspect-applied.log"
snapshot_db "$SUCCESS_SITE" "$WORK/success-after-apply.json"
compare_snapshots "$WORK/success-before.json" "$WORK/success-after-apply.json"
verify_sentinel "$SUCCESS_SITE" "$SUCCESS_ID" "P01 v516 Bootstrap Sentinel"
verify_cli "$SUCCESS_SITE"
echo P01_V516_FULL_INSTALL=PASS
echo P01_V516_BOOTSTRAP_APPLY=PASS
echo P01_V516_PROTECTED_BACKUP=PASS
echo P01_V516_BOOTSTRAP_DATA_RETENTION=PASS

PHASE=LEGACY_CLIENT_REMOTE_READ
php "$ROOT/scripts/p01-v516-legacy-client-read.php" "$SUCCESS_SITE" "$CANDIDATE" "$PROFILE" >"$WORK/legacy-client-read.log" 2>&1 || {
  grep -E '^P01_V516_REMOTE_STOP=[A-Z0-9_:-]+' "$WORK/legacy-client-read.log" || true
  fail LEGACY_CLIENT_REMOTE_READ
}
grep -E '^P01_V516_[A-Z0-9_]+=PASS$' "$WORK/legacy-client-read.log"
test ! -e "$STAGE/p01-v518-legacy-compatibility.zip"
echo P01_V516_OFFICIAL_V518_ASSET_READ=PASS

PHASE=SUCCESS_BOOTSTRAP_ROLLBACK
php "$BOOTSTRAP" rollback --site="$SUCCESS_SITE" --confirm=I_APPROVE_P01_V516_REPOSITORY_ID_BOOTSTRAP_ROLLBACK >"$WORK/success-rollback.log" 2>&1 || {
  grep -E '^P01_V516_REPOSITORY_ID_BOOTSTRAP=BLOCKED:[A-Z0-9_]+' "$WORK/success-rollback.log" || true
  fail BOOTSTRAP_ROLLBACK
}
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=ROLLED_BACK" "$WORK/success-rollback.log"
php "$BOOTSTRAP" inspect --site="$SUCCESS_SITE" >"$WORK/success-inspect-rolled-back.log" 2>&1
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=ROLLED_BACK" "$WORK/success-inspect-rolled-back.log"
verify_original_payload "$SUCCESS_SITE"
snapshot_db "$SUCCESS_SITE" "$WORK/success-after-rollback.json"
compare_snapshots "$WORK/success-before.json" "$WORK/success-after-rollback.json"
verify_sentinel "$SUCCESS_SITE" "$SUCCESS_ID" "P01 v516 Bootstrap Sentinel"
verify_cli "$SUCCESS_SITE"
echo P01_V516_BOOTSTRAP_ROLLBACK=PASS

PHASE=INTERRUPTED_SITE_INSTALL
INTERRUPTED_SITE="$WORK/interrupted-site"
INTERRUPTED_ID="$WORK/interrupted-sentinel-id.txt"
install_full "$FULL" "$INTERRUPTED_SITE" 18513 "P01 v2.47.516 Bootstrap Recovery"
test "$(tr -d '\r\n ' < "$INTERRUPTED_SITE/VERSION.txt")" = "2.47.516"
create_sentinel "$INTERRUPTED_SITE" "$INTERRUPTED_ID" "P01 v516 Recovery Sentinel"
snapshot_db "$INTERRUPTED_SITE" "$WORK/interrupted-before.json"

PHASE=INTERRUPTED_BOOTSTRAP_APPLY
set +e
php - "$INTERRUPTED_SITE" "$CANDIDATE" >"$WORK/interrupted-apply.log" 2>&1 <<'PHP'
<?php
declare(strict_types=1);
$site=realpath($argv[1] ?? '');
$repo=realpath($argv[2] ?? '');
if(!is_string($site)||!is_string($repo)) exit(2);
require_once $repo.'/scripts/p01_v516_repository_id_bootstrap.php';
p01b_load_runtime($site);
$barrier=VfMaintenanceBarrier::globalExclusive(true);
$interrupted=false;
try {
    p01b_check_pending_runtime(true);
    $meta=p01b_site_original($site,$repo);
    $backup=p01b_create_protected_backup();
    $state=p01b_state_root((string)VF_PRIVATE_ROOT,$site);
    try {
        p01b_apply_files($site,$state,$meta,p01b_payload($repo),$backup,1);
    } catch (P01V516BootstrapSimulatedInterruption $expected) {
        $interrupted=true;
    }
} finally {
    $barrier->release();
}
if(!$interrupted) exit(2);
echo "P01_V516_BOOTSTRAP_INTERRUPTED=PASS\n";
exit(97);
PHP
interrupt_rc=$?
set -e
test "$interrupt_rc" -eq 97 || fail INTERRUPTED_APPLY_NOT_REACHED
grep -Fxq "P01_V516_BOOTSTRAP_INTERRUPTED=PASS" "$WORK/interrupted-apply.log"
php "$BOOTSTRAP" inspect --site="$INTERRUPTED_SITE" >"$WORK/interrupted-inspect.log" 2>&1
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=RECOVERY_REQUIRED" "$WORK/interrupted-inspect.log"
echo P01_V516_INTERRUPTED_APPLY=PASS

PHASE=INTERRUPTED_BOOTSTRAP_RECOVERY
php "$BOOTSTRAP" recover --site="$INTERRUPTED_SITE" --confirm=I_APPROVE_P01_V516_REPOSITORY_ID_BOOTSTRAP_ROLLBACK >"$WORK/interrupted-recover.log" 2>&1 || {
  grep -E '^P01_V516_REPOSITORY_ID_BOOTSTRAP=BLOCKED:[A-Z0-9_]+' "$WORK/interrupted-recover.log" || true
  fail INTERRUPTED_RECOVERY
}
grep -Fxq "P01_V516_REPOSITORY_ID_BOOTSTRAP=ROLLED_BACK" "$WORK/interrupted-recover.log"
verify_original_payload "$INTERRUPTED_SITE"
snapshot_db "$INTERRUPTED_SITE" "$WORK/interrupted-after-recovery.json"
compare_snapshots "$WORK/interrupted-before.json" "$WORK/interrupted-after-recovery.json"
verify_sentinel "$INTERRUPTED_SITE" "$INTERRUPTED_ID" "P01 v516 Recovery Sentinel"
verify_cli "$INTERRUPTED_SITE"
echo P01_V516_INTERRUPTED_RECOVERY=PASS
echo P01_V516_RECOVERY_DATA_RETENTION=PASS
echo P01_V516_BOOTSTRAP_ACCEPTANCE=PASS
