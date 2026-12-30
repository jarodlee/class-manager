#!/bin/sh
# Run from the project root after build-agents.sh.
set -eu
python3 installer/tasks.py
build=$(mktemp -d)
cp installer/*.xml installer/setup.nsi installer/check_task.c installer/build-check.sh client/ClassPower*.exe "$build/"
(cd "$build" && sh build-check.sh && makensis -WX setup.nsi && makensis -WX -DREPAIR_UPDATE setup.nsi)
cp "$build/ClassPowerSetup.exe" "$build/ClassPowerRepair-$(cat VERSION).exe" .
python3 installer/release.py
