#!/bin/sh
# The kernel matrix guest: prepare what the dropped user needs, run doctor
# and the suite as that user, and hold the results to the kernel's
# expectations.
#
# Usage (from the host, through vng): ci/guest.sh <id> [KEY=VALUE ...]
#
# <id> selects the entry with the same name in ci/kernels.json. KEY=VALUE
# pairs are exported into the dropped user's environment; CI passes the
# toolchain homes this way, since they live outside the tree the guest
# shares. Exits nonzero when the suite or the expectation check fails, so
# vng's exit status is the job's verdict.
#
# The guest boots as root, and bailey refuses root, so doctor and the suite run
# as the uid that owns the checkout. Only the embedding tests at the end, which
# need a root caller, run as root. Two properties of a virtme guest need
# preparing first, and both were learned by booting one:
#
#   The guest's /tmp is on an overlay whose upper directory only root may
#   write, so bailey's namespace probe fails there for an ordinary user, and
#   an overlay takes no whiteouts and, before Linux 6.6, no user extended
#   attributes. An ext4 image of its own replaces it.
#
#   The user-mode network interface vng creates stays down, so it is
#   addressed by hand: 10.0.2.15 with 10.0.2.2 as its route, the addresses
#   QEMU's user networking answers on. pasta needs an interface with a
#   route to configure the private namespace from.
#
#   The guest reads the host's /etc/resolv.conf, which often names a resolver
#   on the host's loopback. QEMU's user networking answers on 10.0.2.3. The
#   file can also be a link into the guest's empty /run.
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <id> [KEY=VALUE ...]" >&2
    exit 2
fi
id=$1
shift

repo=$(cd "$(dirname "$0")/.." && pwd)
uid=$(stat -c '%u' "$repo")
gid=$(stat -c '%g' "$repo")

# The network interface and a writable /tmp, before anything drops
# privileges.
ip link set eth0 up 2>/dev/null || true
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true
ip route add default via 10.0.2.2 2>/dev/null || true
echo 'nameserver 10.0.2.3' > /run/bailey-resolv.conf
resolv_conf=$(readlink -m /etc/resolv.conf)
if [ ! -e "$resolv_conf" ]; then
    mkdir -p "$(dirname "$resolv_conf")"
    : > "$resolv_conf"
fi
mount --bind /run/bailey-resolv.conf "$resolv_conf"
truncate -s 2G /run/bailey-tmp.ext4
mkfs.ext4 -q /run/bailey-tmp.ext4
mount -o loop /run/bailey-tmp.ext4 /tmp
chmod 1777 /tmp

# The entry decides whether this guest gets a delegated cgroup. The one
# entry that answers no exists to assert the rlimit fallbacks bailey takes
# when the runner uid owns no cgroup at all.
#
# "session" adds the other half of a working delegation: the dropped user's
# process is moved into a leaf of the delegated subtree before anything
# runs. The kernel lets a non-root writer move a process only between
# cgroups whose common ancestor's `cgroup.procs` it may write, so a caller
# sitting in the hierarchy root can create a run's cgroup but never join
# it. Real sessions are always placed inside the subtree they were handed;
# the entry that keeps the caller outside (6.12-cgroup-nojoin) pins the
# skip-with-warning behaviour that answers.
cgroup_and_session=$(python3 -c '
import json, sys
entries = {e["id"]: e for e in json.load(open(sys.argv[1]))["kernel"]}
entry = entries[sys.argv[2]]
print(str(entry.get("cgroup", True)).lower())
print(str(entry.get("session", False)).lower())
' "$repo/ci/kernels.json" "$id") || exit 2
cgroup=$(printf '%s\n' "$cgroup_and_session" | sed -n 1p)
session=$(printf '%s\n' "$cgroup_and_session" | sed -n 2p)

# The 6.12 entry records through the eBPF helper, installed the way a user
# installs it: root-owned at the fixed path bailey trusts, with its
# capabilities. Every other entry runs without one.
if [ "$id" = 6.12 ]; then
    helper_build=$repo/target/release/bailey-bpf-helper
    helper=/usr/local/bin/bailey-bpf-helper
    if [ ! -f "$helper_build" ]; then
        echo "FAIL: $helper_build is missing. Build it with cargo build --release -p bailey-bpf-helper." >&2
        exit 2
    fi
    install -d -o root -g root -m 0755 /usr/local/bin
    install -o root -g root -m 0755 "$helper_build" "$helper"
    for path in /usr/local/bin "$helper"; do
        owner=$(stat -c '%u:%g' "$path")
        mode=$(stat -c '%a' "$path")
        if [ "$owner" != 0:0 ] || [ $((0$mode & 022)) -ne 0 ]; then
            echo "FAIL: $path is $owner mode $mode, not root-owned and closed to writers" >&2
            exit 2
        fi
    done
    setcap cap_bpf,cap_perfmon+ep "$helper"
    caps=$(getcap "$helper")
    case $caps in
        *" cap_perfmon,cap_bpf=ep" | *" cap_bpf,cap_perfmon=ep" | *" = cap_bpf,cap_perfmon+ep") ;;
        *) echo "FAIL: $helper lacks effective cap_bpf and cap_perfmon: $caps" >&2; exit 2 ;;
    esac
    if ! setpriv --reuid "$uid" --regid "$gid" --init-groups \
        sh -c "test -r '$helper' && test -x '$helper'"; then
        echo "FAIL: uid $uid cannot run $helper" >&2
        exit 2
    fi
fi

home=/tmp/bailey-home-$id
mkdir -p "$home/.local/share"
chown -R "$uid:$gid" "$home"
# The skip log is pre-created so the first skip does not depend on write
# permission in /tmp's upper layer, and pre-created owned: a root-owned log
# would silently swallow every append the dropped user makes.
skip_log=/tmp/bailey-skips-$id.log
touch "$skip_log"
chown "$uid:$gid" "$skip_log"
doctor_out=/tmp/bailey-doctor-$id.log
test_status_file=/tmp/bailey-test-status-$id
inner=/tmp/bailey-inner-$id.sh

if [ "$cgroup" = true ]; then
    if ! mountpoint -q /sys/fs/cgroup; then
        mount -t cgroup2 none /sys/fs/cgroup
    fi
    printf '+memory +pids +cpu\n' > /sys/fs/cgroup/cgroup.subtree_control
    mkdir -p /sys/fs/cgroup/ci
    printf '+memory +pids +cpu\n' > /sys/fs/cgroup/ci/cgroup.subtree_control
    # The session leaf exists before the chown, so its interface files end
    # up owned by the user: they are the common ancestor's files the join
    # permission check looks at.
    mkdir -p /sys/fs/cgroup/ci/session
    chown -R "$uid:$gid" /sys/fs/cgroup/ci
    set -- "$@" "BAILEY_CGROUP_ROOT=/sys/fs/cgroup/ci"
fi

# The dropped user's PATH must reach the toolchain. cargo lives in
# CARGO_HOME's bin, which the host's PATH may name anywhere, so whatever
# CARGO_HOME the caller passed, its bin goes first.
cargo_home=
for kv in "$@"; do
    case $kv in
        CARGO_HOME=*) cargo_home=${kv#CARGO_HOME=} ;;
    esac
done
path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[ -n "$cargo_home" ] && path=$cargo_home/bin:$path

# What the dropped user runs. The doctor output is captured for the
# expectation check and printed; the suite's own output streams as it
# goes. The doctor runs without the build directory on its PATH, so it
# describes what a plain install would see. The wait line holds the
# dropped user until its process sits in the session leaf, since doctor
# answers the join question from the caller's own cgroup. The suite's
# thread count is pinned below the vcpu count: deadline and mount tests
# need a scheduler that is not drowning, and libtest otherwise spawns one
# thread per host cpu.
if [ "$session" = true ]; then
    session_wait="/tmp/bailey-session-ready-$id"
    rm -f "$session_wait"
    wait_line="n=0; while [ ! -e '$session_wait' ] && [ \$n -lt 200 ]; do sleep 0.05; n=\$((n+1)); done"
else
    session_wait=
    wait_line=
fi
cat > "$inner" <<INNER
set -u
$wait_line
PATH="$path" $repo/target/debug/bailey doctor 2>&1 | tee "$doctor_out"
echo "=== end doctor ($id) ==="
cd $repo
PATH="$path:$repo/target/debug" RUST_TEST_THREADS=4 cargo test --offline --no-fail-fast
status=\$?
echo \$status > $test_status_file
exit \$status
INNER

echo "=== bailey doctor ($id) ==="
set +e
if [ "$session" = true ]; then
    # The session leaf is written by root: a non-root process cannot move
    # itself out of the hierarchy root, which is precisely the containment
    # this placement exists to satisfy.
    setpriv --reuid "$uid" --regid "$gid" --init-groups \
        env HOME="$home" \
        XDG_DATA_HOME="$home/.local/share" \
        BAILEY_TEST_SKIP_LOG="$skip_log" \
        PATH="$path" \
        "$@" \
        sh "$inner" &
    inner_pid=$!
    echo "$inner_pid" > /sys/fs/cgroup/ci/session/cgroup.procs
    touch "$session_wait"
    wait "$inner_pid"
    inner_status=$?
else
    setpriv --reuid "$uid" --regid "$gid" --init-groups \
        env HOME="$home" \
        XDG_DATA_HOME="$home/.local/share" \
        BAILEY_TEST_SKIP_LOG="$skip_log" \
        PATH="$path" \
        "$@" \
        sh "$inner"
    inner_status=$?
fi
set -e

echo "=== cargo test status ($id): $(cat "$test_status_file")"
echo "=== skip log ($id) ==="
cat "$skip_log"
echo "=== end skip log ($id) ==="

# CI reads everything above from the job log, and so does expectation
# generation: the guest's filesystem is an overlay whose writes never
# reach the shared tree, so the doctor output and the skip log between
# their `=== ` markers are the only way they leave the guest.
check_status=0
"$repo/ci/check-expectations.sh" "$id" "$doctor_out" "$skip_log" || check_status=$?

# The embedding surface is also for callers that run as root, and only root
# can test that. The host's target directory is behind an overlay, so the
# root-owned files this leaves are gone with the guest.
echo "=== tests as root ($id) ==="
if ! mountpoint -q /sys/fs/cgroup; then
    mount -t cgroup2 none /sys/fs/cgroup
fi
root_status=0
(
    cd "$repo"
    env HOME=/root PATH="$path" "$@" RUST_TEST_THREADS=4 \
        cargo test --offline -p bailey --test embed_root -- --ignored
) || root_status=$?

# The worst of the three: a suite failure, a failure as root and a failed
# expectation check are all reasons to fail the job, and any one is enough.
if [ "$inner_status" -ne 0 ]; then
    exit "$inner_status"
fi
if [ "$root_status" -ne 0 ]; then
    exit "$root_status"
fi
exit "$check_status"
