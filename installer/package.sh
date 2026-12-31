#!/bin/sh
# Run from the project root after build-agents.sh.
set -eu
python3 installer/tasks.py
build=$(mktemp -d)
cp installer/*.xml installer/setup.nsi installer/check_task.c installer/build-check.sh client/ClassPower*.exe "$build/"
mode=''
if [ -n "${SCHOOL_CA_SHA256:-}" ]; then
 python3 installer/prepare_ca.py "$SCHOOL_CA_SHA256" "$build/school-root.cer"
 cmp client/school-root.cer "$build/school-root.cer"
 mode=-DSCHOOL_TLS_ROOT
else
 test ! -e client/school-root.cer
fi
(cd "$build" && sh build-check.sh && makensis -WX $mode setup.nsi && makensis -WX $mode -DREPAIR_UPDATE setup.nsi)
cp "$build/ClassPowerSetup.exe" "$build/ClassPowerRepair-$(cat VERSION).exe" .
python3 installer/release.py
