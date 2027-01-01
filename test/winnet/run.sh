#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Every test of wintun, netcfg, guard and helper. Needs no rights, changes
# nothing on this PC. About two minutes. `sh mutate.sh` shows they can fail.
#   sh run.sh            every test
#   sh run.sh --update   write plan.expected.txt anew after a change that is meant; look at the diff
cd "$(dirname "$0")" || exit 1
tmp=out
rm -rf $tmp && mkdir -p $tmp
fail=0
step() { if [ "$1" != 0 ]; then echo "FAIL $2"; fail=1; else echo "ok   $2"; fi; }

(cd layout && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=target cargo build -q --locked) || exit 1
sh build.sh || exit 1
cp winnet.exe $tmp/
layout/target/debug/layout.exe layout | tr -d '\r' > $tmp/rust_layout.txt
layout/target/debug/layout.exe bytes | tr -d '\r' > $tmp/rust_bytes.txt
$tmp/winnet.exe layout | tr -d '\r' | diff - $tmp/rust_layout.txt; step $? "sizes and offsets match windows-sys ($(wc -l < $tmp/rust_layout.txt) lines)"
$tmp/winnet.exe bytes | tr -d '\r' | diff - $tmp/rust_bytes.txt > $tmp/bytes.diff; step $? "structures match byte for byte ($(wc -l < $tmp/rust_bytes.txt) lines)"
$tmp/winnet.exe plan | tr -d '\r' > $tmp/plan.txt
if [ "$1" = --update ]; then
    python check.py $tmp/plan.txt --update plan.expected.txt; step $? "plan.expected.txt written anew"
else
    tr -d '\r' < plan.expected.txt > $tmp/expected.txt
    python check.py $tmp/plan.txt $tmp/expected.txt; step $? "dry run lists"
fi
python walk.py 120 40 > $tmp/walk.txt; step $? "random words and events: $(tail -1 $tmp/walk.txt)"
python walk.py 60 40 fail > $tmp/walkfail.txt; step $? "and with calls of Windows that fail: $(tail -1 $tmp/walkfail.txt)"
$tmp/winnet.exe parser > $tmp/parser.txt; r=$?; grep FAIL $tmp/parser.txt; step $(( r + $(grep -c '^FAIL' $tmp/parser.txt) )) "parser ($(grep -c '^ok' $tmp/parser.txt) checks)"
timeout 30 $tmp/winnet.exe link > $tmp/link.txt; r=$?; grep FAIL $tmp/link.txt; step $(( r + $(grep -c '^FAIL' $tmp/link.txt) )) "hello over loopback ($(grep -c '^ok' $tmp/link.txt) checks)"

dll=${KNET_TOOLS:-../../.tools}/wintun/x/wintun/bin/amd64/wintun.dll
dll=$(cygpath -u "$dll")
cp $dll $tmp/wintun.dll
mkdir -p $tmp/elsewhere && cp winnet.exe $tmp/elsewhere/helper.exe
timeout 90 $tmp/winnet.exe processes "$(cygpath -w "$PWD/$tmp/elsewhere/helper.exe")" > $tmp/processes.txt; r=$?; grep FAIL $tmp/processes.txt; step $(( r + $(grep -c '^FAIL' $tmp/processes.txt) )) "namespace, two folders, pump, handover, trial watch ($(grep -c '^ok' $tmp/processes.txt) checks)"
timeout 30 $tmp/winnet.exe note > $tmp/note.txt; r=$?; grep FAIL $tmp/note.txt; step $(( r + $(grep -c '^FAIL' $tmp/note.txt) )) "note of what was left ($(grep -c '^ok' $tmp/note.txt) checks)"

# the protected part, with Program Files redirected into the test folder
mkdir -p $tmp/pf $tmp/linked $tmp/target $tmp/pf2 $tmp/nodll $tmp/changed-part
MSYS_NO_PATHCONV=1 cmd /c mklink /J "$(cygpath -w "$PWD/$tmp/linked")\\knet" "$(cygpath -w "$PWD/$tmp/target")" > /dev/null
timeout 90 $tmp/winnet.exe part "$(cygpath -w "$PWD/$tmp/pf")" "$(cygpath -w "$PWD/$tmp/linked")" > $tmp/part.txt; r=$?; grep FAIL $tmp/part.txt; step $(( r + $(grep -c '^FAIL' $tmp/part.txt) )) "protected part in a test folder ($(grep -c '^ok' $tmp/part.txt) checks)"
python partcheck.py $tmp/part.txt; step $? "what the protected part runs"
cp winnet.exe $tmp/nodll/
timeout 30 $tmp/nodll/winnet.exe part-refuses "$(cygpath -w "$PWD/$tmp/pf2")" 12 > $tmp/nodll.txt; grep -q '^ok' $tmp/nodll.txt && ! grep -q '^FAIL' $tmp/nodll.txt; step $? "without wintun.dll nothing is installed"
cp winnet.exe $tmp/changed-part/; cp $dll $tmp/changed-part/wintun.dll; printf x >> $tmp/changed-part/wintun.dll
timeout 30 $tmp/changed-part/winnet.exe part-refuses "$(cygpath -w "$PWD/$tmp/pf2")" 14 > $tmp/changedpart.txt; grep -q '^ok' $tmp/changedpart.txt && ! grep -q '^FAIL' $tmp/changedpart.txt; step $? "a changed DLL is not installed"

timeout 90 $tmp/winnet.exe soak > $tmp/soak.txt; r=$?; grep FAIL $tmp/soak.txt; step $(( r + $(grep -c "^FAIL" $tmp/soak.txt) )) "3000 rounds of the reads keep memory flat"

# real reads, and the DLL: the right one, then a changed one
timeout 60 $tmp/winnet.exe real "$(cygpath -w "$(realpath $dll)")" > $tmp/real.txt; r=$?; grep FAIL $tmp/real.txt; step $(( r + $(grep -c '^FAIL' $tmp/real.txt) )) "real reads and wintun.dll ($(grep -c '^ok' $tmp/real.txt) checks)"
adapter() { powershell -NoProfile -Command "(Get-NetAdapter -IncludeHidden | Where-Object Status -eq '$1' | Select-Object -First 1).Name" | tr -d '\r'; }
$tmp/winnet.exe here "$(adapter Up)" "$(adapter 'Not Present')" > $tmp/here.txt; r=$?; grep FAIL $tmp/here.txt; step $(( r + $(grep -c '^FAIL' $tmp/here.txt) )) "an adapter that is there and one that only was ($(grep -c '^ok' $tmp/here.txt) checks)"
cp $dll $tmp/bad.dll; printf x >> $tmp/bad.dll; mkdir -p $tmp/changed; cp winnet.exe $tmp/changed/; mv $tmp/bad.dll $tmp/changed/wintun.dll
$tmp/changed/winnet.exe bad-dll > $tmp/baddll.txt; grep -q '^ok' $tmp/baddll.txt; step $? "a changed DLL is refused"
exit $fail
