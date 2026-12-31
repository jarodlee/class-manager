#!/bin/sh
set -eu
: ${WOL_HOST:?Set WOL_HOST to the server IPv4 address}
mkdir -p client
pin=${SCHOOL_CA_SHA256:-}
rm -f client/school-root.cer
if [ -n "$pin" ]; then
 python3 installer/prepare_ca.py "$pin" client/school-root.cer
fi
export GOOS=windows CGO_ENABLED=0
g=$(GOTOOLCHAIN=go1.20.14 go env GOROOT)
for GOARCH in amd64 386; do
 export GOARCH
 suffix=''
 if [ "$GOARCH" = 386 ]; then suffix=32; fi
 go build -trimpath -ldflags="-s -w -H windowsgui -X main.serverAddr=$WOL_HOST -X main.schoolRootSHA256=$pin" -o "client/ClassPower$suffix.exe" power.go trust_windows.go update.go wallpaper.go desktop_windows.go controls_windows.go programs.go identity.go identity_windows.go telemetry.go telemetry_windows.go share_windows.go snapshot_size.go snapshot_upload.go
 GOROOT="$g" GO111MODULE=off "$g/bin/go" build -trimpath -ldflags="-s -w -H windowsgui -X main.serverAddr=$WOL_HOST -X main.schoolRootSHA256=$pin" -o "client/ClassPowerLegacy$suffix.exe" power.go trust_windows.go update.go wallpaper.go desktop_windows.go controls_windows.go programs.go identity.go identity_windows.go telemetry.go telemetry_windows.go share_windows.go snapshot_size.go snapshot_upload.go
done
