#!/usr/bin/env bash
# gRPC interop (grpcio); same as BOT_IMPL=grpcio ./run_interop.sh. BOT_IMPL=go checks the kit.
cd "$(dirname "$0")" && BOT_IMPL=${BOT_IMPL:-grpcio} exec ./run_interop.sh
