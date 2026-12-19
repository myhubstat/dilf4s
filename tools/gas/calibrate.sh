#!/usr/bin/env bash
# The gas calibration as the schedule's prices are derived (docs/specs/jlvm.md section 7): every case of GasCases,
# timed by both node harnesses in separate processes, one at a time, each pinned to one CPU. As the hosted campaign
# does (tools/gas/job.sh), a process times one group of cases from its own cases file, so it holds that group's live
# set alone: each `shape.py` suite, then `rest`, the export's cases no suite names (`shape.py --partition`), each
# backend from the file a hosted job of that group on that backend times (a suite's cases but those shape.py's EXCLUDED
# declares that backend cannot price). A case two suites name is timed with each. Process i of every group runs before
# process i + 1 of any. The JVM runs in the reference configuration (GasRatios.Reference), which GasRatios checks before
# it measures.
#
# usage: tools/gas/calibrate.sh <out dir> [jvm processes (10)] [rust processes (3)] [rounds (101)] [substrings]
#   CPU=<n> picks the CPU (default 0); run it on a quiet machine. The out dir must not exist, and one run claims it, so
#   no other run's files are priced. A filter (`|`-separated substrings) times only the cases whose names contain one:
#   each group's cases file holds only those, so both harnesses time the same cases, and a group with none is not run;
#   a filter no case meets is refused (shape.py's NoMatchingCases) before the Rust build, as is one that leaves the
#   backends that run none (a backend given 0 processes is not run). Each group's cases file, raw rounds and GC logs
#   on each backend are in <out dir>/<group>/<backend>, and <out dir>/groups lists those timed as <group>/<backend>;
#   the group's table, both backends joined (tools/gas/ratios.py --group), is <out dir>/<group>/summary.tsv.
set -euo pipefail

out=${1:?usage: tools/gas/calibrate.sh <out dir> [jvm processes] [rust processes] [rounds] [filter]}
jvms=${2:-10}
rusts=${3:-3}
rounds=${4:-101}
filter=${5:-}
cpu=${CPU:-0}
# the counts and rounds as decimal integers, checked before the out dir is claimed: a count is at least 0, one of them
# at least 1, and rounds at least 1
for count in "$jvms" "$rusts"; do
  [[ $count =~ ^(0|[1-9][0-9]{0,3})$ ]] || { echo "calibrate.sh: a process count is 0 to 9999: $count" >&2; exit 2; }
done
[[ $rounds =~ ^[1-9][0-9]{0,5}$ ]] || { echo "calibrate.sh: rounds are 1 to 999999: $rounds" >&2; exit 2; }
((jvms > 0 || rusts > 0)) || { echo "calibrate.sh: no process to run on either backend" >&2; exit 2; }
reference=(-Xms4g -Xmx4g -XX:+UseSerialGC -XX:+AlwaysPreTouch)

# one mkdir claims the directory: of two runs given one path, only the first goes on
mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out" || { echo "calibrate.sh: a calibration writes a fresh directory it creates: $out" >&2; exit 2; }
out=$(realpath -e -- "$out")
cd "$(dirname "$0")/../.."
tools/sbt -batch "export benchmarks/Test/fullClasspath" | tail -1 > "$out/classpath"
java -Xmx4g -cp "$(cat "$out/classpath")" xyz.kd5ujc.benchmarks.GasRatios export "$out/cases.tsv"
python3 tools/gas/shape.py --partition "$out/cases.tsv" "$out" "$filter" > "$out/groups"
mapfile -t partitioned < "$out/groups"

# each line is <group>/<backend>, a closed set shape.py wrote: any other backend stops the run before anything is
# timed. The files of the backends that run are the selection both the timing and the tables use; a filter that leaves
# them none (it keeps only cases another backend times) is refused before the Rust build
groups=()
for g in "${partitioned[@]}"; do
  case "${g##*/}" in
    jvm) if ((jvms > 0)); then groups+=("$g"); fi ;;
    rust) if ((rusts > 0)); then groups+=("$g"); fi ;;
    *) echo "calibrate.sh: unknown backend in $g" >&2; exit 2 ;;
  esac
done
((${#groups[@]} > 0)) || { echo "calibrate.sh: the filter leaves the backends that run no case" >&2; exit 2; }
printf '%s\n' "${groups[@]}" > "$out/groups"
(cd lang/rust/native && cargo build --release -p dilf4s-jlvm --example gas_ratios)

for ((i = 1; i <= (jvms > rusts ? jvms : rusts); i++)); do
  for g in "${groups[@]}"; do
    case "${g##*/}" in
      jvm)
        if ((i <= jvms)); then
          taskset -c "$cpu" java "${reference[@]}" "-Xlog:gc:file=$out/$g/jvm-$i.gc" -cp "$(cat "$out/classpath")" \
            xyz.kd5ujc.benchmarks.GasRatios measure "$rounds" '' "$out/$g/cases.tsv" > "$out/$g/jvm-$i.tsv"
          sleep 20
        fi ;;
      rust)
        if ((i <= rusts)); then
          taskset -c "$cpu" lang/rust/native/target/release/examples/gas_ratios "$out/$g/cases.tsv" "$rounds" \
            > "$out/$g/rust-$i.tsv"
          sleep 20
        fi ;;
    esac
  done
done
# every group's table, then the status: a group ratios.py refuses (its reason on stderr) fails the run. Each backend's
# files are held to its cases file (ratios.py --group: every case it lists timed, each process in its order). With both
# backends timed, the table joins them by name (each case timed by both but a backend that excludes it, named alike,
# priced at the higher); with one, it is that backend's alone (--only-<backend>)
mapfile -t names < <(printf '%s\n' "${groups[@]%/*}" | uniq)
if ((jvms == 0)); then alone=(--only-rust); elif ((rusts == 0)); then alone=(--only-jvm); else alone=(); fi
analysed=0
for n in "${names[@]}"; do
  python3 tools/gas/ratios.py --group "${alone[@]}" "$out/$n" > "$out/$n/summary.tsv" || analysed=1
done
echo "calibration done: $out (${#names[@]} groups)"
exit "$analysed"
