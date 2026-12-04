#!/bin/sh
# builds build/dsound.dll (32-bit) and copies it into the mod folder (..). Needs: pip install ziglang
cd "$(dirname "$0")" && mkdir -p build && \
python -m ziglang cc -target x86-windows-gnu -shared -O2 -s -Wall -o build/dsound.dll src/enginepatch.c src/dsound.def && \
cp build/dsound.dll ../dsound.dll
