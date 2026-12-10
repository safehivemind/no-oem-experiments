#!/bin/sh
set -eu

if [ "$#" -ne 3 ] || [ "$2" = "$3" ]; then
    echo 'usage: run.sh OUTPUT_DIR BIG_CPU LITTLE_CPU (distinct CPU IDs)' >&2
    exit 1
fi

out=$1
case $out in /*) ;; *) out=./$out ;; esac
big=$2
little=$3
bin=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$out"
for file in env.txt test_mee.txt results.csv run.log; do
    if [ -e "$out/$file" ] || [ -L "$out/$file" ]; then
        echo "output already exists: $out/$file" >&2
        exit 1
    fi
done

echo "Saving benchmark output to $out (diagnostics in run.log)" >&2
exec 2>"$out/run.log"
{
    uname -a
    for prop in ro.product.device ro.build.fingerprint ro.build.version.release; do
        value=$(getprop "$prop")
        printf '%s=%s\n' "$prop" "$value"
    done
    for governor in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
        printf '%s: ' "$governor"
        cat "$governor"
    done
    grep '^CPU part[[:space:]]*:' /proc/cpuinfo
    (cd "$bin" && sha256sum bench2 test_mee)
    printf 'big_cpu=%s\nlittle_cpu=%s\n' "$big" "$little"
} >"$out/env.txt"

"$bin/test_mee" >"$out/test_mee.txt"
printf '%s\n' 'impl,op,pattern,region_bytes,block,arity,height,mode,cpu,rep,iters,ns_per_block,MB_per_s' >"$out/results.csv"

run_config() {
    region=$1 block=$2 height=$3 mode=$4 op=$5 cpu=$6
    iters=$((region / block))
    if [ "$iters" -lt 20000 ]; then iters=20000; fi
    printf 'region=%s block=%s arity=8 height=%s mode=%s op=%s cpu=%s iters=%s\n' \
        "$region" "$block" "$height" "$mode" "$op" "$cpu" "$iters" >&2
    "$bin/bench2" --region-bytes "$region" --block "$block" --arity 8 \
        --height "$height" --mode "$mode" --op "$op" --reps 10 --iters "$iters" \
        --cpu "$cpu" >>"$out/results.csv"
}

run_geometry() {
    for op in read write; do
        for core in "$big" "$little"; do
            if run_config "$1" "$2" "$3" ce "$op" "$core"; then
                continue
            else
                status=$?
                if [ "$status" -ne 2 ]; then exit "$status"; fi
                echo 'skipped rejected geometry' >&2
                return 0
            fi
        done
    done
}

for r in 8192 262144 4194304 67108864; do
    for b in 64 1024 4096; do
        run_geometry "$r" "$b" auto
    done
done
# Height 3 is already covered by the minimum-height matrix.
for h in 2 4 5 6; do
    run_geometry 262144 1024 "$h"
done
run_config 8192 1024 auto sw read "$big"
echo 'sweep complete' >&2
