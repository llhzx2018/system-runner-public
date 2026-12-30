#!/usr/bin/env bash
# Existing real FULL/Atomic gate; preserve historical assertions.
set -Eeuo pipefail
if [ "$MODE" = 'reviewed-updater-self-upgrade' ]; then trap 'echo P01_GATE_FAIL_LINE=$LINENO' ERR; fi
FULL="$ART/VF-Start-V${VERSION}-FULL.zip"
UPDATE="$ART/VF_Start_V${VERSION}_UPDATE.zip"
WORK="/tmp/p01-maintenance-gate"
rm -rf "$WORK"
mkdir -p "$WORK/update"
unzip -q "$UPDATE" -d "$WORK/update"
REPAIR="$WORK/update/repair-v${VERSION}.php"

test -f "$REPAIR"
test "$(unzip -Z1 "$UPDATE")" = "repair-v${VERSION}.php"
unzip -t "$FULL" >/dev/null
unzip -t "$UPDATE" >/dev/null
php -l "$REPAIR" >/dev/null
php "$REPAIR" --self-test | tee /tmp/p01-atomic-selftest.json
grep -Fq '"ok":true' /tmp/p01-atomic-selftest.json

assert_no_private_payload() {
  local zip="$1"
  if unzip -Z1 "$zip" | grep -Ei '(^|/)(\.runtime\.php|.*\.sqlite3?$|.*\.db$|private/|backups?/|sessions?/|tokens?/|staging/)' >/tmp/p01-private-hits.txt; then
    cat /tmp/p01-private-hits.txt
    echo PRIVATE_PAYLOAD_LEAK
    exit 90
  fi
}
assert_no_private_payload "$FULL"
assert_no_private_payload "$UPDATE"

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
  local pass="ReleaseGate!${port}"
  curl -fsS -c "$cookie" -b "$cookie" -X POST "http://127.0.0.1:$port/setup.php"               --data-urlencode "setup_csrf=$csrf"               --data-urlencode "site_title=$title"               --data-urlencode "admin_password=$pass"               --data-urlencode "admin_password_confirm=$pass"               -o "/tmp/setup-post-$port.html"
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


# v520 uses the existing DB and same Atomic transaction; no history is
# manufactured for already-installed older versions. Check exact rows in a
# fresh process after each real CLI execution. Other versions are unchanged.
ssh_history_count() {
  php -r '
    $root=$argv[1];$rt=include $root."/app/.runtime.php";
    $db=new PDO("sqlite:".$rt["db_file"],null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $rows=$db->query("SELECT * FROM update_history WHERE operation_id LIKE '\''ssh-%'\''")->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)!==(int)$argv[2])exit(11);
    foreach($rows as $row){
      if(!preg_match("/^ssh-[0-9]{14}-[a-f0-9]{16}$/D",$row["operation_id"])
        ||$row["package_id"]!=="vf-start"||$row["from_version"]!=="2.47.519"
        ||$row["to_version"]!=="2.47.520"||$row["result"]!=="success"
        ||$row["failure_stage"]!==""||$row["release_manifest_sha256"]!==""
        ||$row["update_package_sha256"]!==""||strtotime($row["started_at"])===false
        ||strtotime($row["completed_at"])<strtotime($row["started_at"]))exit(12);
    }' "$1" "$2"
}

install_full "$FULL" "$WORK/target-full" 18511 "VF Start V$VERSION FULL Gate"
test "$(tr -d '\r\n ' < "$WORK/target-full/VERSION.txt")" = "$VERSION"
echo P01_CLEAN_FULL_INSTALL=PASS

install_full "$REL/VF-Start-V${SOURCE}-FULL.zip" "$WORK/upgrade" 18512 "VF Start V$SOURCE Upgrade Source"
cat >"$WORK/upgrade/sentinel.php" <<'PHP'
<?php
declare(strict_types=1);
require __DIR__.'/app/bootstrap.php';
$repo=new VfRepository(vf_db());
$cat=$repo->createCategory(['name'=>'Release Sentinel','description'=>'','icon'=>'','is_private'=>1,'sort_order'=>0]);
$link=$repo->saveLink(null,['surface'=>'start','category_id'=>$cat,'title'=>'Release Sentinel Link','url'=>'https://example.com/release-sentinel','description'=>'must survive atomic','tags'=>['release-sentinel'],'is_private'=>1,'is_pending'=>0]);
file_put_contents('/tmp/p01-sentinel-id.txt',(string)$link['id']);
PHP
php "$WORK/upgrade/sentinel.php"
rm "$WORK/upgrade/sentinel.php"
cp "$REPAIR" "$WORK/upgrade/repair-v${VERSION}.php"
php "$WORK/upgrade/repair-v${VERSION}.php" --verify-source="$WORK/upgrade" | tee /tmp/p01-source-verify.json
grep -Fq '"ok":true' /tmp/p01-source-verify.json
php "$WORK/upgrade/repair-v${VERSION}.php" --run="$WORK/upgrade" | tee /tmp/p01-atomic-success.json
grep -Fq '"ok":true' /tmp/p01-atomic-success.json
test "$(tr -d '\r\n ' < "$WORK/upgrade/VERSION.txt")" = "$VERSION"
(cd "$WORK/upgrade" && php cli/verify.php) | grep -Fx 'VERIFY_PASS=YES'
php -r 'require $argv[1]."/app/bootstrap.php"; $id=(int)trim(file_get_contents("/tmp/p01-sentinel-id.txt")); $s=vf_db()->prepare("SELECT title,is_private FROM links WHERE id=?"); $s->execute([$id]); $r=$s->fetch(PDO::FETCH_ASSOC); if(!$r||$r["title"]!=="Release Sentinel Link"||(int)$r["is_private"]!==1) exit(1); echo "SENTINEL_PRESERVED\n";' "$WORK/upgrade"

cp "$REPAIR" "$WORK/upgrade/repair-v${VERSION}.php"
php "$WORK/upgrade/repair-v${VERSION}.php" --run="$WORK/upgrade" | tee /tmp/p01-atomic-repeat.json
grep -Fq '"already_current":true' /tmp/p01-atomic-repeat.json
echo P01_ATOMIC_UPGRADE_AND_IDEMPOTENCY=PASS
if [ "$VERSION" = "2.47.520" ] && [ "$SOURCE" = "2.47.519" ]; then
  ssh_history_count "$WORK/upgrade" 1
  ssh_history_count "$WORK/target-full" 0
  echo P01_V520_SSH_HISTORY_IDEMPOTENT=PASS
fi

install_full "$REL/VF-Start-V${SOURCE}-FULL.zip" "$WORK/rollback" 18513 "VF Start V$SOURCE Rollback Source"
cat >"$WORK/rollback/sentinel.php" <<'PHP'
<?php
declare(strict_types=1);
require __DIR__.'/app/bootstrap.php';
$repo=new VfRepository(vf_db());
$cat=$repo->createCategory(['name'=>'Rollback Sentinel','description'=>'','icon'=>'','is_private'=>1,'sort_order'=>0]);
$link=$repo->saveLink(null,['surface'=>'start','category_id'=>$cat,'title'=>'Rollback Sentinel Link','url'=>'https://example.com/rollback-sentinel','description'=>'must survive rollback','tags'=>['rollback-sentinel'],'is_private'=>1,'is_pending'=>0]);
file_put_contents('/tmp/p01-rollback-id.txt',(string)$link['id']);
PHP
php "$WORK/rollback/sentinel.php"
rm "$WORK/rollback/sentinel.php"
cp "$REPAIR" "$WORK/rollback/repair-v${VERSION}.php"
set +e
VF_ATOMIC_TEST_FAIL_AFTER_APPLY=1 php "$WORK/rollback/repair-v${VERSION}.php" --run="$WORK/rollback" >/tmp/p01-rollback.out 2>/tmp/p01-rollback.err
rollback_rc=$?
set -e
test "$rollback_rc" -ne 0
test "$(tr -d '\r\n ' < "$WORK/rollback/VERSION.txt")" = "$SOURCE"
(cd "$WORK/rollback" && php cli/verify.php) | grep -Fx 'VERIFY_PASS=YES'
php -r 'require $argv[1]."/app/bootstrap.php"; $id=(int)trim(file_get_contents("/tmp/p01-rollback-id.txt")); $s=vf_db()->prepare("SELECT title FROM links WHERE id=?"); $s->execute([$id]); if($s->fetchColumn()!=="Rollback Sentinel Link") exit(1); echo "ROLLBACK_SENTINEL_PRESERVED\n";' "$WORK/rollback"
echo P01_ATOMIC_ROLLBACK=PASS
if [ "$VERSION" = "2.47.520" ] && [ "$SOURCE" = "2.47.519" ]; then
  ssh_history_count "$WORK/rollback" 0
  echo P01_V520_SSH_HISTORY_ROLLBACK=PASS
fi

unzip -p "$FULL" VERSION.txt | tr -d '\r\n ' | grep -Fx "$VERSION"
if [ "$MODE" = "legacy-bridge" ]; then
  unzip -p "$FULL" release-manifest.json | php -r '
  $m=json_decode(stream_get_contents(STDIN),true);
  if(!is_array($m)||($m["version"]??"")!=="2.47.516"
    ||($m["source_version"]??"")!=="2.47.515"
    ||($m["source_commit"]??"")!==$argv[1]
    ||($m["stage"]??"")!=="OFFICIAL_ARTIFACT_CONTENT"
    ||($m["release_type"]??"")!=="P01_PHP_MAJOR_BRIDGE"
    ||($m["schema_change"]??true)!==false
    ||($m["deployable"]??false)!==true
    ||($m["runtime_data_included"]??true)!==false
    ||($m["bridge"]["laravel_target_version"]??"")!=="2.47.517"
    ||($m["bridge"]["cloudpanel_migration_executed"]??true)!==false
    ||($m["bridge"]["production_authorized"]??true)!==false)
      exit(1);
  echo "P01_V516_RELEASE_MANIFEST=PASS\n";' "$TARGET_SHA"
  unzip -p "$FULL" app/LegacyMajorOwnerApiActions.php | grep -Fq 'vf_require_recent_auth();'
  unzip -p "$FULL" app/BrandUpload.php | grep -Fq 'vf_brand_upload'
  echo P01_V516_FINAL_CLEAN_FULL_ATOMIC_RECOVERY_GATE=PASS
else
unzip -p "$FULL" release-manifest.json | php -r '$m=json_decode(stream_get_contents(STDIN),true); if(($m["version"]??"")!==$argv[1]||($m["source_version"]??"")!==$argv[2]||empty($m["maintenance_release"]["schema_unchanged"])) exit(1); echo "P01_RELEASE_MANIFEST=PASS\n";' "$VERSION" "$SOURCE"
echo P01_MAINTENANCE_ARTIFACT_GATE=PASS
fi

if [ "$MODE" = 'reviewed-updater-self-upgrade' ]; then
  check_existing_auth() {
    local root="$1" port="$2" pass="$3" title="$4"
    local cookie="$WORK/auth-$port.cookie" response="$WORK/auth-$port.json"
    php -S "127.0.0.1:$port" -t "$root" >"$WORK/auth-$port.log" 2>&1 &
    local pid=$!
    printf "%s\n" "$pid" >"/tmp/server-$port.pid"
    trap 'kill "$pid" >/dev/null 2>&1 || true' RETURN
    for _ in $(seq 1 50); do
      curl -fsS "http://127.0.0.1:$port/api.php?action=health" >/dev/null 2>&1 && break
      sleep 1
    done
    curl -fsS "http://127.0.0.1:$port/api.php?action=bootstrap" -o "$response"
    python3 - "$response" "$title" <<'PY'
import json,sys
row=json.load(open(sys.argv[1]))
assert row["site"]["auth"] is False and row["csrf"] is None
assert sys.argv[2] not in json.dumps(row.get("data",{}))
PY
    local body status
    body="$(php -r 'echo json_encode(["password"=>$argv[1]]);' "$pass")"
    status="$(curl -sS -c "$cookie" -b "$cookie" -H 'Content-Type: application/json' --data "$body" "http://127.0.0.1:$port/api.php?action=login" -o "$response" -w '%{http_code}')"
    test "$status" = 200
    grep -Fq '"ok":true' "$response"
    curl -fsS -b "$cookie" "http://127.0.0.1:$port/api.php?action=bootstrap" -o "$response"
    python3 - "$response" "$title" <<'PY'
import json,sys
row=json.load(open(sys.argv[1]))
assert row["site"]["auth"] is True and row["csrf"]
assert sys.argv[2] in json.dumps(row.get("data",{}))
PY
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
    trap - RETURN
  }
  check_existing_auth "$WORK/upgrade" 18521 "ReleaseGate!18512" "Release Sentinel Link"
  check_existing_auth "$WORK/rollback" 18522 "ReleaseGate!18513" "Rollback Sentinel Link"
  echo P01_SELF_UPGRADE_AUTH_AND_PRIVATE_DATA=PASS


  if [ "$VERSION" = "2.47.520" ] && [ "$SOURCE" = "2.47.519" ]; then
    # Real history INSERT failure must fail the Atomic transaction, not leave
    # the target version installed with an unrecorded/false success.
    php -r '$r=include $argv[1]."/app/.runtime.php";$p=new PDO("sqlite:".$r["db_file"]);$p->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);$p->exec("CREATE TRIGGER deny_test_ssh_history BEFORE INSERT ON update_history BEGIN SELECT RAISE(ABORT, '\''history failure fixture'\''); END");' "$WORK/rollback"
    cp "$REPAIR" "$WORK/rollback/repair-v$VERSION.php"
    set +e
    php "$WORK/rollback/repair-v$VERSION.php" --run="$WORK/rollback" >"$WORK/history-failure.log" 2>&1
    history_rc=$?
    set -e
    test "$history_rc" -ne 0
    grep -Fq "history failure fixture" "$WORK/history-failure.log"
    test "$(tr -d '\r\n ' < "$WORK/rollback/VERSION.txt")" = "$SOURCE"
    php "$REPAIR" --verify-source="$WORK/rollback" | grep -Fq '"ok":true'
    ssh_history_count "$WORK/rollback" 0
    php -r '$r=include $argv[1]."/app/.runtime.php";$p=new PDO("sqlite:".$r["db_file"]);$p->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);$p->exec("DROP TRIGGER deny_test_ssh_history");' "$WORK/rollback"
    echo P01_V520_SSH_HISTORY_WRITE_FAILURE_ROLLBACK=PASS
  fi
  cp "$REPAIR" "$WORK/rollback/repair-v$VERSION.php"
  set +e
  VF_ATOMIC_TEST_HARD_EXIT_AFTER_APPLY=1 php "$WORK/rollback/repair-v$VERSION.php" --run="$WORK/rollback" >"$WORK/interruption.out" 2>"$WORK/interruption.err"
  interrupted_rc=$?
  set -e
  test "$interrupted_rc" = 97
  php -r '
    $rt=include $argv[1]."/app/.runtime.php";
    $j=json_decode(file_get_contents($rt["data_dir"]."/updates/p01-atomic-transaction.json"),true);
    if(!is_array($j)||($j["phase"]??"")!=="source_applied"||!is_file($j["stage"]."/database.sqlite")||!is_file($j["stage"]."/config.bin")||!is_file($j["stage"]."/source-meta.json"))exit(1);
    $p=new PDO("sqlite:".$j["stage"]."/database.sqlite");
    if($p->query("PRAGMA integrity_check")->fetchColumn()!=="ok"||$p->query("SELECT COUNT(*) FROM links WHERE title=".$p->quote("Rollback Sentinel Link")." AND is_private=1")->fetchColumn()!=1)exit(2);
    echo "P01_SELF_UPGRADE_RECOVERY_POINT=PASS\n";
  ' "$WORK/rollback"
  php "$WORK/rollback/repair-v$VERSION.php" --run="$WORK/rollback" >"$WORK/interrupted-recovery.json"
  python3 - "$WORK/interrupted-recovery.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["ok"] is True and r["interrupted_recovered"] is True
PY
  test "$(tr -d '\r\n ' < "$WORK/rollback/VERSION.txt")" = "$VERSION"
  (cd "$WORK/rollback" && php cli/verify.php) | grep -Fx 'VERIFY_PASS=YES'
  php -r '
    $rt=include $argv[1]."/app/.runtime.php";
    if(file_exists($rt["data_dir"]."/updates/p01-atomic-transaction.json"))exit(1);
    require $argv[1]."/app/bootstrap.php";
    $n=vf_db()->query("SELECT COUNT(*) FROM links WHERE title=".vf_db()->quote("Rollback Sentinel Link")." AND is_private=1")->fetchColumn();
    if($n!=1)exit(2);
  ' "$WORK/rollback"
  check_existing_auth "$WORK/rollback" 18523 "ReleaseGate!18513" "Rollback Sentinel Link"
  echo P01_SELF_UPGRADE_INTERRUPTED_RECOVERY=PASS
  if [ "$VERSION" = "2.47.520" ] && [ "$SOURCE" = "2.47.519" ]; then
    ssh_history_count "$WORK/rollback" 1
    echo P01_V520_SSH_HISTORY_INTERRUPTED_RECOVERY=PASS
  fi
fi
