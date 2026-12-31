#!/usr/bin/env bash
# Owner maintenance only. Scoped guard preparation never registers a runner.
# Historical apply/rollback remains four-service only; no network or product changes.
# Apply on the dedicated VF Hyper-V test VM after pausing new job requests.
set -Eeuo pipefail
umask 077
export LC_ALL=C
[[ $EUID == 0 && $(hostname) == victor ]] || { echo REFUSED_HOST; exit 2; }
units=(
 actions.runner.llhzx2018-vf-startnew.VF-P01-HyperV.service
 actions.runner.llhzx2018-vf-doc.VF-P02-HyperV.service
 actions.runner.llhzx2018-vf-server-ops.VF-P07-HyperV.service
 actions.runner.llhzx2018-vf-adops.VF-P08-HyperV.service
)
p02=${units[1]}
slice=/etc/systemd/system/vftest.slice
daemon=/etc/docker/daemon.json
lock=/run/lock/vf-shared-heavy.lock
queue=/run/lock/vf-shared-native-tickets/tickets
backup=/var/backups/vf-hyperv-resource-guard-20261201
dropin() { printf '/etc/systemd/system/%s.d/90-vf-resource-guard.conf' "$1"; }
d() { docker --host unix:///var/run/docker.sock "$@"; }
need() { if ! "$@"; then echo "REFUSED: $*"; exit 2; fi; }
idle() {
 local containers tickets
 ! pgrep -x Runner.Worker >/dev/null || return 1
 containers=$(d ps -aq) || return 1
 [[ -z "$containers" && -d "$queue" ]] || return 1
 tickets=$(find "$queue" -maxdepth 1 -name '*.json' -print -quit) || return 1
 [[ -z "$tickets" ]]
}
# One shared profile for the original installation and subsequent scoped additions.
runner_profile() {
 cat <<'UNIT'
[Service]
Slice=vftest.slice
CPUAccounting=yes
MemoryAccounting=yes
TasksAccounting=yes
CPUQuota=800%
MemoryHigh=10G
MemoryMax=12G
MemorySwapMax=1G
TasksMax=768
KillMode=control-group
SendSIGKILL=yes
TimeoutStopSec=30s
OOMPolicy=kill
Restart=no
UNIT
}
# Match only the two reviewed aggregate profiles, not arbitrary weaker limits.
# The historical four-service apply/rollback below remains unchanged.
aggregate_profile_matches() {
 local total_kib="$1" high="$2" max="$3"
 [[ "$total_kib" =~ ^[1-9][0-9]*$ ]] || return 1
 case "$high:$max" in
   15032385536:17179869184) (( total_kib >= 19922944 ));;
   # 16 GiB VM candidate: at least 15.5 GiB visible, >=1.5 GiB nominal
   # physical headroom outside the 14 GiB shared memory ceiling.
   13958643712:15032385536) (( total_kib >= 16252928 ));;
   *) return 1;;
 esac
}
aggregate_readback() {
 local cg=/sys/fs/cgroup/vftest.slice total_kib high max
 total_kib=$(awk '/^MemTotal:/{print $2}' /proc/meminfo) || return 1
 high=$(cat "$cg/memory.high") || return 1
 max=$(cat "$cg/memory.max") || return 1
 [[ -f /sys/fs/cgroup/cgroup.controllers ]] &&
 systemctl is-active --quiet vftest.slice &&
 aggregate_profile_matches "$total_kib" "$high" "$max" &&
 [[
    "$(cat "$cg/memory.swap.max")" == 2147483648 &&
    "$(cat "$cg/pids.max")" == 2048 &&
    "$(cat "$cg/cpu.max")" == "900000 100000" ]]
}
new_unit_scope() {
 local mode="$1" unit="$2" dir cfg cg prop value actual
 # Existing physical names are reserved even after a repository rename.
 [[ "$unit" =~ ^actions\.runner\.llhzx2018-[a-z0-9][a-z0-9._-]{1,70}\.VF-[A-Z][0-9]{2}(-C[0-9]{2})?-HyperV\.service$ ]] ||
   { echo REFUSED_NEW_UNIT_IDENTITY; return 2; }
 [[ ! "$unit" =~ \.VF-(P01|P02|P07|P08)-HyperV\.service$ ]] ||
   { echo REFUSED_EXISTING_RUNNER; return 2; }
 need test -f "$lock"
 need test ! -L "$lock"
 need test "$(stat -c '%U %a %h' "$lock")" = "victor 600 1"
 need aggregate_readback
 need systemctl is-active --quiet docker.service
 need test "$(d info --format '{{.CgroupDriver}}/{{.CgroupVersion}}')" = systemd/2
 need python3 -c 'import json; assert json.load(open("/etc/docker/daemon.json"))["cgroup-parent"] == "vftest.slice"'
 cfg=$(dropin "$unit")
 dir=$(dirname "$cfg")
 if [[ "$mode" == prepare-new ]]; then
   # Caller has already acquired the existing maintenance lock and paused
   # intake; this mode neither starts a service nor touches existing units.
   need idle
   need test "$(systemctl show "$unit" -p LoadState --value || true)" = not-found
   need test ! -e "$dir"
   need test ! -L "$dir"
   need test "$(stat -c '%u:%a' /etc/systemd/system)" = 0:755
   mkdir -m 0755 -- "$dir"
   ( set -o noclobber; runner_profile > "$cfg" )
   chmod 0644 "$cfg"
   echo "VF_NEW_RUNNER_GUARD_PREPARED:$unit"
   return 0
 fi
 need test -d "$dir"
 need test ! -L "$dir"
 need test "$(stat -c '%u:%a' "$dir")" = 0:755
 need test -f "$cfg"
 need test ! -L "$cfg"
 need test "$(stat -c '%u:%a:%h' "$cfg")" = 0:644:1
 need cmp -s "$cfg" <(runner_profile)
 need test "$(systemctl show "$unit" -p LoadState --value)" = loaded
 need test "$(systemctl show "$unit" -p User --value)" = victor
 for prop in Slice MemoryHigh MemoryMax MemorySwapMax TasksMax KillMode SendSIGKILL OOMPolicy Restart TimeoutStopUSec CPUQuotaPerSecUSec; do
   case "$prop" in
     Slice) value=vftest.slice;; MemoryHigh) value=10737418240;; MemoryMax) value=12884901888;;
     MemorySwapMax) value=1073741824;; TasksMax) value=768;; KillMode) value=control-group;;
     SendSIGKILL) value=yes;; OOMPolicy) value=kill;; Restart) value=no;; TimeoutStopUSec) value=30s;;
     CPUQuotaPerSecUSec) value=8s;;
   esac
   actual=$(systemctl show "$unit" -p "$prop" --value)
   need test "$actual" = "$value"
 done
 if [[ "$mode" == verify-new-config ]]; then
   need test "$(systemctl show "$unit" -p MainPID --value)" = 0
   echo "VF_NEW_RUNNER_CONFIG_VERIFIED:$unit"
   return 0
 fi
 need systemctl is-active --quiet "$unit"
 cg=$(systemctl show "$unit" -p ControlGroup --value)
 need test "$cg" = "/vftest.slice/$unit"
 cg="/sys/fs/cgroup$cg"
 need test "$(cat "$cg/memory.max")" = 12884901888
 need test "$(cat "$cg/memory.high")" = 10737418240
 need test "$(cat "$cg/memory.swap.max")" = 1073741824
 need test "$(cat "$cg/pids.max")" = 768
 need test "$(cat "$cg/cpu.max")" = "800000 100000"
 echo "VF_NEW_RUNNER_CGROUP_VERIFIED:$unit"
}
# New-unit paths never enter the historical four-service apply/rollback.
case "${1:-apply}" in
 prepare-new|verify-new-config|verify-new)
   [[ $# == 2 ]] || { echo REFUSED_ARGUMENTS; exit 2; }
   new_unit_scope "$1" "$2"
   exit $?
   ;;
esac
# The legacy global operation is incompatible with additional protected units.
# Preserve the aggregate slice rather than removing it under a new service.
legacy_units_only() {
 local cfg known u
 for cfg in /etc/systemd/system/actions.runner.llhzx2018-*.service.d/90-vf-resource-guard.conf; do
  [[ -e "$cfg" || -L "$cfg" ]] || continue
  known=0
  for u in "${units[@]}"; do [[ "$cfg" == "$(dropin "$u")" ]] && known=1; done
  [[ "$known" == 1 ]] || { echo REFUSED_ADDITIONAL_PROTECTED_UNIT; exit 2; }
 done
}
legacy_units_only

rollback_idle() {
 local tickets
 if systemctl is-active --quiet docker.service; then idle; return; fi
 # A failed daemon start during this transaction must not prevent restoration.
 ! pgrep -x dockerd >/dev/null || return 1
 ! pgrep -x Runner.Worker >/dev/null || return 1
 [[ -d "$queue" ]] || return 1
 tickets=$(find "$queue" -maxdepth 1 -name '*.json' -print -quit) || return 1
 [[ -z "$tickets" ]]
}
need test -f /sys/fs/cgroup/cgroup.controllers
need test -f "$lock"
need test ! -L "$lock"
need test "$(stat -c '%U %a %h' "$lock")" = "victor 600 1"
exec 9<"$lock"
if [[ ${1:-apply} == rollback ]]; then
 need flock -n -x 9
 need rollback_idle
else
 # Existing P01 may be finishing. Never hold the heavy lock while waiting
 # for a live Worker, and never interrupt a current job to obtain it.
 ready=0
 for ((i=0;i<90;i++)); do
   if idle && flock -n -x 9; then
     if idle; then ready=1; break; fi
     flock -u 9
   fi
   if ((i==0)); then echo VF_GUARD_WAITING_FOR_EXISTING_JOB_TO_DRAIN; fi
   sleep 10
 done
 need test "$ready" = 1
fi
legacy_units_only
for u in "${units[@]}"; do
 need test "$(systemctl show "$u" -p LoadState --value)" = loaded
 need test "$(systemctl show "$u" -p User --value)" = victor
done
# A rollback changes only files installed by this script and restores original
# active services. Refuse if an unrelated administrator edited them meanwhile.
restore() {
 local u
 legacy_units_only
 need rollback_idle
 for u in "${units[@]}"; do systemctl stop "$u" || return 1; done
 for u in "${units[@]}"; do rm -f -- "$(dropin "$u")" || return 1; done
 if systemctl is-active --quiet vftest.slice; then systemctl stop vftest.slice || return 1; fi
 rm -f -- "$slice" || return 1
 if [[ -f "$backup/daemon.original" ]]; then
   cp -a -- "$backup/daemon.original" "$daemon" || return 1
 else
   rm -f -- "$daemon" || return 1
 fi
 systemctl daemon-reload || return 1
 systemctl restart docker.service || return 1
 while IFS= read -r u; do
   if [[ -n "$u" && "$u" != "$p02" ]]; then systemctl start "$u" || return 1; fi
 done < "$backup/active.before"
 echo VF_HOST_GUARD_ROLLBACK_COMPLETE
}
if [[ ${1:-apply} == rollback ]]; then
 need test -d "$backup"
 need sha256sum -c "$backup/applied.sha256"
 restore
 exit 0
fi
need test "${1:-apply}" = apply
need test ! -e "$backup"
need test ! -L "$daemon"
need test ! -e "$slice"
need test "$(d info --format '{{.CgroupDriver}}/{{.CgroupVersion}}')" = systemd/2
need systemctl is-active --quiet docker.service
need test "$(systemctl show "$p02" -p MainPID --value)" = 0
need test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -ge 10485760
need test "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)" -ge 19922944
need test "$(nproc)" -ge 10
for u in "${units[@]}"; do need test ! -e "$(dropin "$u")"; done
need d image inspect --format '{{.Id}}' mysql:8.4
mkdir -m 0700 "$backup"
cp -- "$0" "$backup/guard.sh"
: > "$backup/active.before"
for u in "${units[@]}"; do
 if systemctl is-active --quiet "$u"; then echo "$u" >> "$backup/active.before"; fi
done
if [[ -e "$daemon" ]]; then
 need test -f "$daemon"
 cp -a -- "$daemon" "$backup/daemon.original"
fi
python3 - "$daemon" "$backup/daemon.next" <<'PY'
import json, pathlib, sys
p, out = map(pathlib.Path, sys.argv[1:])
obj = json.loads(p.read_text()) if p.exists() else {}
assert isinstance(obj, dict)
assert "cgroup-parent" not in obj, "REFUSED_EXISTING_DOCKER_PARENT"
obj["cgroup-parent"] = "vftest.slice"
out.write_text(json.dumps(obj, indent=2) + "\n")
PY
need dockerd --validate --config-file "$backup/daemon.next"
need idle
# All healthy services are idle; do not restart the failed P02 until its
# old queue and fail-closed toolchain candidate are independently cleared.
changed=1
probe=""
cleanup_on_error() {
 rc=$?
 trap - EXIT
 if [[ -n "$probe" ]]; then d rm -f "$probe" >/dev/null 2>&1 || true; fi
 if (( rc != 0 && changed == 1 )); then
   echo VF_HOST_GUARD_APPLY_FAILED
   # Never roll back across a newly active job.
   if rollback_idle; then restore || echo VF_ROLLBACK_INCOMPLETE; else echo VF_GUARDS_RETAINED_BUSY; fi
 fi
 exit "$rc"
}
trap cleanup_on_error EXIT
for u in "${units[@]}"; do
 need idle
 systemctl stop "$u"
done
cat > "$slice" <<'UNIT'
[Unit]
Description=VF existing shared test resource boundary
[Slice]
CPUAccounting=yes
MemoryAccounting=yes
TasksAccounting=yes
CPUQuota=900%
MemoryHigh=14G
MemoryMax=16G
MemorySwapMax=2G
TasksMax=2048
UNIT
chmod 0644 "$slice"
for u in "${units[@]}"; do
 mkdir -p "$(dirname "$(dropin "$u")")"
 runner_profile > "$(dropin "$u")"
 chmod 0644 "$(dropin "$u")"
done
install -m 0600 "$backup/daemon.next" "$daemon"
systemctl daemon-reload
systemd-analyze verify "$slice" "${units[@]}"
systemctl start vftest.slice
systemctl restart docker.service
need test "$(cat /sys/fs/cgroup/vftest.slice/memory.max)" = 17179869184
need test "$(cat /sys/fs/cgroup/vftest.slice/memory.high)" = 15032385536
need test "$(cat /sys/fs/cgroup/vftest.slice/memory.swap.max)" = 2147483648
need test "$(cat /sys/fs/cgroup/vftest.slice/pids.max)" = 2048
need test "$(cat /sys/fs/cgroup/vftest.slice/cpu.max)" = "900000 100000"
echo VF_AGGREGATE_LIMITS=PASS
# Bounded task test: never more than 24 threads, at most 15 seconds.
systemd-run --quiet --wait --pipe --collect --unit="vf-guard-pids-$$" --slice=vftest.slice \
 -p TasksMax=16 -p MemoryMax=96M -p MemorySwapMax=0 -p RuntimeMaxSec=15s \
 /usr/bin/python3 -c '
import pathlib, threading
p=pathlib.Path("/sys/fs/cgroup"+open("/proc/self/cgroup").read().strip().split("::",1)[1])
assert (p/"pids.max").read_text().strip()=="16"
event=threading.Event(); threads=[]; refused=False
try:
    for _ in range(24):
        t=threading.Thread(target=event.wait,args=(8,))
        try: t.start()
        except RuntimeError: refused=True; break
        threads.append(t)
    assert refused and 0<len(threads)<16
finally:
    event.set()
    for t in threads: t.join()
print("VF_BOUNDED_TASK_LIMIT=PASS")
'
# Bounded local memory enforcement (80 MiB maximum allocation, 64 MiB child
# cgroup, zero swap). This cannot reproduce the former 19 GiB global OOM.
mu="vf-guard-memory-$$.service"
if systemd-run --quiet --wait --pipe --unit="$mu" --slice=vftest.slice \
 -p MemoryMax=64M -p MemorySwapMax=0 -p OOMPolicy=kill -p RuntimeMaxSec=15s \
 /usr/bin/python3 -c '
import pathlib
p=pathlib.Path("/sys/fs/cgroup"+open("/proc/self/cgroup").read().strip().split("::",1)[1])
assert (p/"memory.max").read_text().strip()=="67108864"
print("VF_BOUNDED_MEMORY_ARMED",flush=True)
a=bytearray(80*1024*1024)
'; then
 echo VF_BOUNDED_MEMORY_NOT_ENFORCED; exit 3
fi
need test "$(systemctl show "$mu" -p Result --value)" = oom-kill
systemctl reset-failed "$mu"
echo VF_BOUNDED_LOCAL_OOM=PASS
# Two sleeping children only. Prove timed termination of the entire local unit.
tu="vf-guard-timeout-$$.service"
if systemd-run --quiet --wait --pipe --unit="$tu" --slice=vftest.slice \
 -p TasksMax=16 -p MemoryMax=96M -p RuntimeMaxSec=3s -p TimeoutStopSec=3s \
 -p KillMode=control-group -p SendSIGKILL=yes \
 /bin/bash -c 'sleep 30 & sleep 30 & wait'; then
 echo VF_BOUNDED_TIMEOUT_NOT_ENFORCED; exit 3
fi
need test "$(systemctl show "$tu" -p Result --value)" = timeout
tpath=$(systemctl show "$tu" -p ControlGroup --value)
if [[ -n "$tpath" && -e "/sys/fs/cgroup$tpath/cgroup.events" ]]; then
 need grep -qx 'populated 0' "/sys/fs/cgroup$tpath/cgroup.events"
fi
systemctl reset-failed "$tu"
echo VF_BOUNDED_SUBPROCESS_CLEANUP=PASS
# Verify the default Docker parent, without pulling or starting a database.
probe=$(d run --pull=never --rm -d --network none --memory 96m --memory-swap 96m \
 --cpus 0.25 --pids-limit 32 --entrypoint /bin/sh mysql:8.4 -c 'sleep 30')
pid=$(d inspect --format '{{.State.Pid}}' "$probe")
pcg=$(awk -F:: 'NR==1 {print $2}' "/proc/$pid/cgroup")
[[ "$pcg" == /vftest.slice/docker-*.scope ]] || { echo VF_DOCKER_PARENT_FAIL; exit 3; }
need test "$(cat "/sys/fs/cgroup$pcg/memory.max")" = 100663296
need test "$(cat "/sys/fs/cgroup$pcg/pids.max")" = 32
d rm -f "$probe" >/dev/null
probe=""
echo VF_DOCKER_RESOURCE_BOUNDARY=PASS
sha256sum "$slice" "$daemon" > "$backup/applied.sha256"
for u in "${units[@]}"; do sha256sum "$(dropin "$u")" >> "$backup/applied.sha256"; done
# From here retain guards even if a listener fails or a new job begins.
changed=0
while IFS= read -r u; do
 [[ -n "$u" && "$u" != "$p02" ]] && systemctl start "$u"
done < "$backup/active.before"
for u in "${units[@]}"; do
 systemctl show "$u" -p Id -p ActiveState -p MainPID -p Slice \
  -p MemoryHigh -p MemoryMax -p TasksMax -p KillMode -p OOMPolicy
done
for u in "${units[@]}"; do
 [[ "$u" == "$p02" ]] && continue
 if grep -Fxq "$u" "$backup/active.before"; then
   need systemctl is-active --quiet "$u"
   cg=$(systemctl show "$u" -p ControlGroup --value)
   [[ "$cg" == /vftest.slice/"$u" ]] || { echo VF_RUNNER_PARENT_FAIL; exit 3; }
   need test "$(cat "/sys/fs/cgroup$cg/memory.max")" = 12884901888
   need test "$(cat "/sys/fs/cgroup$cg/memory.high")" = 10737418240
   need test "$(cat "/sys/fs/cgroup$cg/memory.swap.max")" = 1073741824
   need test "$(cat "/sys/fs/cgroup$cg/pids.max")" = 768
   need test "$(cat "/sys/fs/cgroup$cg/cpu.max")" = "800000 100000"
   echo "VF_RUNNER_CGROUP_READBACK=PASS:$u"
 fi
done
free -h
echo VF_HOST_GUARD_APPLIED_P02_HELD
echo "ROLLBACK: sudo bash $backup/guard.sh rollback"
