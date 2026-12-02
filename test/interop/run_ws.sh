#!/usr/bin/env bash
# WebSocket interop (Python websockets); same as BOT_IMPL=websockets ./run_interop.sh. BOT_IMPL=go-ws checks the kit.
cd "$(dirname "$0")" && BOT_IMPL=${BOT_IMPL:-websockets} exec ./run_interop.sh
