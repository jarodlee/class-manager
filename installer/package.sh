#!/bin/sh
# Run from the project root after build-agents.sh.
set -eu
python3 installer/tasks.py
build=$(mktemp -d)
cp installer/*.xml installer/setup.nsi client/ClassPower*.exe "$build/"
(cd "$build" && makensis -WX setup.nsi)
cp "$build/ClassPowerSetup.exe" .
python3 installer/release.py
