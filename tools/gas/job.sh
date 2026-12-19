#!/usr/bin/env bash
# One calibration job: one shape (a token, shape.py: a deduplication input, a suite of named cases or `rest`, the cases
# no suite names), one backend, on one machine, from a bundle (bundle.sh). It records the machine (environment.txt, cpu-model, libc), checks the shape's
# exact outcomes, and then either measures `processes` processes (measure) or stops there (capacity: whether the JVM
# evaluates the shape in its heap at all). Each command's exit
# status and wall time go to status.tsv, the pinned CPU's /proc/stat line before and after each process to stat.tsv,
# and the JVM's collections to *.gc. A process that fails or times out keeps its output as *.incomplete: it is evidence,
# never a timing. A check that exits nonzero or lacks its exact rows (status.tsv `check-exact` 1) measures nothing, and
# fails a measuring job (a capacity job records it as its result); so do no completed process, a refused analysis and
# a failed `campaign.py --confirm`. cases.tsv is the cases file, the shape's cases this backend times (a suite's but
# those shape.py's EXCLUDED declares it cannot price), and expected-outcomes the outcome the check must print for each
# of its lines (`shape.py --outcomes`), which the check's rows are held to. ratios.py's table of the complete
# processes is summary.tsv; `outcome` is a line for people, which no tool reads.
#
# usage: tools/gas/job.sh <bundle> <out> <measure|capacity> <jvm|rust> <shape> <rounds> <processes> <heap GiB>
#   CPU=<n> pins (default: the last CPU this process may run on); PROCESS_TIMEOUT and CHECK_TIMEOUT bound each command
#   (seconds); JOB_ID names the job in job.json (default: the out directory's name); PRICING (required or indicative,
#   plan.py's `Pricing`; default required) is what its confirmation holds the processes to, recorded in job.json.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ $# -eq 8 ]] || { sed -n 's/^# usage: //p' "$0" >&2; exit 2; }
bundle=$(realpath "$1")
out=$(realpath -m "$2")
mode=$3 backend=$4 shape=$5 rounds=$6 processes=$7 heap=$8
# the job's commands, bound once from its mode and backend (a closed set): no later step reads their text again
case "$mode/$backend" in
  measure/jvm) check_command=jvm_check process_command=jvm_process measuring=1 ;;
  measure/rust) check_command=rust_check process_command=rust_process measuring=1 ;;
  capacity/jvm) check_command=jvm_check process_command=none measuring=0 ;;
  *) echo "unknown mode/backend $mode/$backend" >&2; exit 2 ;;
esac
cpu=${CPU:-$(python3 -c 'import os; print(max(os.sched_getaffinity(0)))')}
pricing=${PRICING:-required}
# a capacity job prices nothing, so it is never indicative (plan.py refuses the field on a capacity group)
case "$measuring/$pricing" in
  1/required|1/indicative|0/required) ;;
  0/indicative) echo "a capacity job takes no pricing" >&2; exit 2 ;;
  *) echo "unknown pricing $pricing" >&2; exit 2 ;;
esac
process_timeout=${PROCESS_TIMEOUT:-18000}
check_timeout=${CHECK_TIMEOUT:-2400}
[[ ! -e $out ]] || { echo "$out exists: a job writes a fresh directory, so no earlier run's files are priced" >&2; exit 2; }
mkdir -p "$out"
IFS=: read -ra entries < "$bundle/classpath"
classpath=""
for e in "${entries[@]}"; do classpath+="${classpath:+:}$bundle/$e"; done
# an exhausted heap exits 3 (ExitOnOutOfMemoryError), apart from other failures (1) and timeouts (124, 137)
jvm=(java "-Xms${heap}g" "-Xmx${heap}g" -XX:+UseSerialGC -XX:+AlwaysPreTouch -XX:+ExitOnOutOfMemoryError)
measure_args=("$rounds" '' "$out/cases.tsv" "$heap")

{
  echo "commit $(cat "$bundle/commit")"
  echo "job $mode $backend $shape rounds=$rounds processes=$processes heap=${heap}g cpu=$cpu"
  date -u '+start %Y-%m-%dT%H:%M:%SZ'
  uname -a
  ldd --version | sed -n 1p
  java -version 2>&1
  nproc
  free -b
  cat /sys/fs/cgroup/cpu.max 2>/dev/null || true
  lscpu
} > "$out/environment.txt" 2>&1
awk -F': ' -v c="$cpu" '/^processor/ { p = $2 } /^model name/ && p == c { print $2; exit }' /proc/cpuinfo > "$out/cpu-model"
getconf GNU_LIBC_VERSION > "$out/libc"
python3 - "$out/job.json" "${JOB_ID:-$(basename "$out")}" "$mode" "$backend" "$shape" "$rounds" "$processes" "$heap" \
  "$pricing" <<'JOB'
import json, sys
path, id, mode, backend, shape, rounds, processes, heap, pricing = sys.argv[1:]
json.dump(dict(id=id, mode=mode, backend=backend, shape=shape, rounds=int(rounds), processes=int(processes), heap=int(heap),
               pricing=pricing), open(path, 'w'))
JOB
printf 'label\tstatus\tseconds\n' > "$out/status.tsv"
printf 'label\tcpu\tuser\tnice\tsystem\tidle\tiowait\tirq\tsoftirq\tsteal\n' > "$out/stat.tsv"

stat() {
  awk -v l="$1" -v c="cpu$cpu" '$1 == "cpu" || $1 == c { print l "\t" $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5 "\t" $6 "\t" $7 "\t" $8 "\t" $9 }' /proc/stat >> "$out/stat.tsv"
}

# run <label> <timeout> <stdout> <stderr> <command...>: records the status and wall time, never stops the job
run() {
  local label=$1 limit=$2 stdout=$3 stderr=$4 status=0 start
  shift 4
  start=$(date +%s.%N)
  timeout -k 30 "$limit" taskset -c "$cpu" "$@" > "$stdout" 2> "$stderr" || status=$?
  printf '%s\t%s\t%s\n' "$label" "$status" "$(awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')" >> "$out/status.tsv"
  return "$status"
}

python3 "$here/shape.py" "$bundle/all-cases.tsv" "$out/cases.tsv" "$shape" "$backend"
python3 "$here/shape.py" --outcomes "$shape" "$backend" > "$out/expected-outcomes"

# the check asserts the exact dedup outcome (first occurrences for unique, true for intersect) and that every other work
# completes, and prints one row per case: its exact name, in order, a whole-number charge and the outcome its shape
# expects (`ok`, or `false` for a comparison false by design): as many rows as cases, and as many expected outcomes. A
# case whose baseline fails is refused (FailedBaseline): the check exits nonzero, and no row is accepted after it
checked() {
  awk -F '\t' 'FILENAME == ARGV[1] { name[FNR] = $1; n = FNR; next } FILENAME == ARGV[2] { outcome[FNR] = $1; m = FNR; next }
    NF != 3 || $1 != name[FNR] || $2 !~ /^-?[0-9]+$/ || $3 != outcome[FNR] { bad = 1 }
    END { exit bad || FNR != n || m != n }' "$out/cases.tsv" "$out/expected-outcomes" "$1"
}
jvm_check() {
  run jvm-check "$check_timeout" "$out/jvm-check.log" "$out/jvm-check.err" \
    "${jvm[@]}" "-Xlog:gc:file=$out/jvm-check.gc" -cp "$classpath" xyz.kd5ujc.benchmarks.GasRatios check "$out/cases.tsv"
}
rust_check() {
  run rust-check "$check_timeout" "$out/rust-check.log" "$out/rust-check.err" "$bundle/gas_ratios" "$out/cases.tsv" check
}
# jvm_process <i> and rust_process <i>: a failed or timed-out process keeps its output as *.incomplete
jvm_process() {
  run "jvm-$1" "$process_timeout" "$out/jvm-$1.tsv" "$out/jvm-$1.err" \
    "${jvm[@]}" "-Xlog:gc:file=$out/jvm-$1.gc" -cp "$classpath" xyz.kd5ujc.benchmarks.GasRatios measure "${measure_args[@]}" ||
    mv "$out/jvm-$1.tsv" "$out/jvm-$1.incomplete"
}
rust_process() {
  run "rust-$1" "$process_timeout" "$out/rust-$1.tsv" "$out/rust-$1.err" "$bundle/gas_ratios" "$out/cases.tsv" "$rounds" ||
    mv "$out/rust-$1.tsv" "$out/rust-$1.incomplete"
}
exact=0
"$check_command" || exact=1
checked "$out/$backend-check.log" || exact=1
printf 'check-exact\t%s\t0.0\n' "$exact" >> "$out/status.tsv"
if ((exact != 0)); then
  echo "check failed: no timings" | tee "$out/outcome"
  # a capacity job's failed check is its result; a measuring job's is a failure
  exit "$measuring"
fi
if ((measuring == 0)); then
  echo "check passed in ${heap} GiB" | tee "$out/outcome"
  exit 0
fi

for ((i = 1; i <= processes; i++)); do
  stat "before-$i"
  "$process_command" "$i"
  stat "after-$i"
done
complete=("$out/$backend"-*.tsv)
if [[ ! -e ${complete[0]} ]]; then
  echo "no process completed: no timings" | tee "$out/outcome"
  exit 1
fi
if ! python3 "$here/ratios.py" "$out" > "$out/summary.tsv" 2> "$out/analysis.err"; then
  echo "analysis refused: see analysis.err" | tee "$out/outcome"
  exit 1
fi
# the campaign's own confirmation: every planned process priced, its check, exit, case, rounds and charges vouched for
if ! python3 "$here/campaign.py" --confirm "$out" > "$out/confirm.tsv" 2>&1; then
  echo "not confirmed: see confirm.tsv" | tee "$out/outcome"
  exit 1
fi
echo "measured ${#complete[@]} of $processes processes" | tee "$out/outcome"
