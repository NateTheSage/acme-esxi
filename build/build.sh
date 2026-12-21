#!/bin/sh
#
# Build the acme-esxi VIB and offline bundle into artifacts/.
# Needs only git and Python 3.6+; see build/README.md.

exec python3 "$(dirname "$0")/build_vib.py" "$@"
