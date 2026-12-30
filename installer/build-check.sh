#!/bin/sh
# Build in the NSIS staging directory. Win32 also runs on 64-bit Windows.
set -eu
i686-w64-mingw32-gcc -Os -s -Wall -Wextra -Werror -municode \
    -o CheckUpdateTask.exe check_task.c -ltaskschd -lole32 -loleaut32 -luuid
