#!/bin/bash
# AIMer constant-time check over compiler versions and optimization options
# (docs/aimer/5-verification-certificate.md). Same method as aimer-verify ct (measure.rs).
#   bash verify/scripts/aimer-ct-matrix.sh memcheck TARGET [TOOLCHAINS] [OPTS]   build and run here
#   bash verify/scripts/aimer-ct-matrix.sh build TARGET [TOOLCHAINS] [OPTS]      build only
#   bash verify/scripts/aimer-ct-matrix.sh asm TARGET [TOOLCHAINS] [OPTS]        machine code by source line
#   bash verify/scripts/aimer-ct-matrix.sh vm "CONDITIONS" "SETS"                aarch64 memcheck in qemu-system
#                                                                    (set name kat: T1 without Valgrind)
# TOOLCHAINS: "1.87 stable nightly", OPTS: "0 1 2 3 s z 3lto" (3lto: opt-level 3 and fat LTO)
# SETS: "128f 128s 192f 192s 256f 256s" (default all six, also for memcheck: env SETS)
# Environment: OUT (default $HOME/kpqc-fuzz/aimer/ct-matrix), JOBS (default 3), SETS, and for vm:
# VM_ROOT (ext4 file system of an arm64 Ubuntu cloud image with Valgrind and libc6-dbg installed; only
# read), VM_KERNEL (from the same image), VM_CPUS, VM_MEM, VM_NAME. The guest boots
# straight into the check: under emulation systemd runs into its time limits for devices.
set -eu
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/kpqc-fuzz/aimer/ct-matrix}
T=${CARGO_TARGET_DIR:-$HOME/kpqc-target}/aimer-ct-matrix
CMD=$1 TARGET=${2:-}
mkdir -p "$OUT" "$T"
options() { # opt name: profile settings
    export CARGO_PROFILE_RELEASE_OPT_LEVEL=${1%lto} CARGO_PROFILE_RELEASE_LTO=off
    [ "$1" = 3lto ] && export CARGO_PROFILE_RELEASE_LTO=fat
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
}
case $CMD in
memcheck | build | asm)
    for tc in ${3:-1.87 stable nightly}; do
        for o in ${4:-0 1 2 3 s z 3lto}; do echo "$tc $o"; done
    done | xargs -P "${JOBS:-3}" -L 1 bash "$SELF" "one-$CMD" "$TARGET"
    ;;
one-memcheck | one-build)
    tc=$3 o=$4 c=$2-$3-$4
    options "$o"
    cd "$ROOT/verify"
    CARGO_TARGET_DIR=$T/$c cargo "+$tc" build -j 1 --release -q -p aimer-tests --no-default-features \
        --features rust-impl --target "$2" 2> "$OUT/$c.build" || { echo "BUILD FAILED $c"; exit 0; }
    B=$T/$c/$2/release/aimer-verify
    {
        rustc "+$tc" -V
        sha256sum < "$B"
        # with fat LTO few functions of the crate keep a symbol of their own
        echo "functions of aimer-sig with a symbol: $(nm -C "$B" | grep -ci ' t .*aimer_sig::')"
    } > "$OUT/$c.info"
    [ "$CMD" = one-build ] && { echo "built $c"; exit 0; }
    "$B" check --baseline "$ROOT/baseline/aimer" --target rust --suite T1 > "$OUT/$c.kat" 2>&1 || echo "KAT FAILED $c"
    for m in ${SETS:-128f 128s 192f 192s 256f 256s}; do
        valgrind --error-limit=no --read-inline-info=yes --num-callers=40 --main-stacksize=33554432 \
            --log-file="$OUT/$c-$m.log" "$B" ct --target rust --param $m > "$OUT/$c-$m.txt" 2>&1 || echo "RUN FAILED $c $m"
    done
    echo "done $c"
    ;;
one-asm)
    tc=$3 o=$4 c=$2-$3-$4
    options "$o"
    cd "$ROOT/verify/aimer-asm"
    # an archive with fat LTO has the whole program in one object
    CARGO_TARGET_DIR=$T/asm-$c cargo "+$tc" build -j 1 --release -q --target "$2" 2> "$OUT/asm-$c.build" ||
        { echo "BUILD FAILED asm $c"; exit 0; }
    case $2 in thumb*) P=arm-none-eabi- ;; aarch64*) P=aarch64-linux-gnu- ;; *) P= ;; esac
    python3 ../scripts/aimer-asm-branches.py "$T/asm-$c/$2/release/libaimer_asm.a" ${P}objdump ${P}addr2line > "$OUT/asm-$c.txt"
    echo "done asm $c"
    ;;
vm)
    V=$OUT/vm${VM_NAME:-}
    rm -rf "$V"
    mkdir -p "$V/share"
    for c in $2; do cp "$T/aarch64-unknown-linux-gnu-$c/aarch64-unknown-linux-gnu/release/aimer-verify" "$V/share/$c"; done
    for m in $3; do for c in $2; do echo "$c $m"; done; done > "$V/share/jobs"
    # the set name kat: T1 (official KAT, all six sets) without Valgrind, against a copy of the baseline
    case " $3 " in *" kat "*) cp -r "$ROOT/baseline/aimer" "$V/share/baseline" ;; esac
    cat > "$V/init" <<'G'
#!/bin/bash
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev; mount -t tmpfs tmp /tmp
modprobe 9p; modprobe 9pnet_virtio
mkdir -p /tmp/ct && mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 ct /tmp/ct && cd /tmp/ct || poweroff -f
{ valgrind --version; uname -a; } > guest.info 2>&1
# expensive-definedness-checks: exact carry in additions, as Valgrind does on x86 by default (the
# HAETAE check needed it on aarch64; the same options are used here).
xargs -P "$(nproc)" -L 1 bash -c 'cp /tmp/ct/$0 /tmp/$0-$1
    if [ "$1" = kat ]; then /tmp/$0-$1 check --baseline /tmp/ct/baseline --target rust --suite T1 > /tmp/ct/$0-kat.txt 2>&1
        echo "$(date +%T) $0 $1 rc $?" >> /tmp/ct/progress; rm /tmp/$0-$1; exit 0; fi
    valgrind --error-limit=no --read-inline-info=yes --num-callers=40 \
    --expensive-definedness-checks=yes --main-stacksize=33554432 --log-file=/tmp/$0-$1.log /tmp/$0-$1 ct --target rust --param $1 > /tmp/$0-$1.txt 2>&1; r=$?
    cp /tmp/$0-$1.log /tmp/$0-$1.txt /tmp/ct/; rm /tmp/$0-$1*
    echo "$(date +%T) $0 $1 rc $r" >> /tmp/ct/progress' < jobs
echo "$(date +%T) finished" >> progress
sync
poweroff -f
G
    qemu-img create -q -f qcow2 -F raw -b "$VM_ROOT" "$V/root.qcow2"
    # the overlay gets the init script through a small second disk image
    truncate -s 4M "$V/init.img"
    mkdir "$V/initdir"
    install -m 755 "$V/init" "$V/initdir/init"
    mke2fs -q -t ext4 -d "$V/initdir" "$V/init.img"
    # no network device: nothing is downloaded
    qemu-system-aarch64 -machine virt -cpu cortex-a72 -smp "${VM_CPUS:-3}" -m "${VM_MEM:-2048}" \
        -accel tcg,thread=multi -nographic -no-reboot -nic none \
        -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd -kernel "$VM_KERNEL" \
        -append 'root=/dev/vda rw console=ttyAMA0 panic=5 init=/bin/bash -- -c "mount -t devtmpfs dev /dev; mkdir -p /i; mount /dev/vdb /i && exec /i/init"' \
        -drive if=none,id=d0,format=qcow2,file="$V/root.qcow2" -device virtio-blk-pci,drive=d0,addr=4 \
        -drive if=none,id=d1,format=raw,file="$V/init.img" -device virtio-blk-pci,drive=d1,addr=5 \
        -virtfs local,path="$V/share",mount_tag=ct,security_model=none < /dev/null > "$V/console.log" 2>&1
    for c in $2; do
        for m in $3; do
            if [ "$m" = kat ]; then
                cp "$V/share/$c-kat.txt" "$OUT/aarch64-unknown-linux-gnu-$c.kat" || echo "MISSING $c kat"
                continue
            fi
            for e in log txt; do
                cp "$V/share/$c-$m.$e" "$OUT/aarch64-unknown-linux-gnu-$c-$m.$e" || echo "MISSING $c $m"
            done
        done
    done
    tail -1 "$V/share/progress"
    ;;
esac
