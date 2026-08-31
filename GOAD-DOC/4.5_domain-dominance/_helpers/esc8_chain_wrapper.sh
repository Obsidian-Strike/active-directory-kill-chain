#!/usr/bin/env bash
# Wrapper that handles the sudo prompt internally so the recorded command
# remains a short single-line 'bash <wrapper>' and the new konsole doesn't
# need its own sudo authentication.
set -u
SCRIPT=/home/kali/Desktop/GOAD-DOC/4.5_domain-dominance/_helpers/esc8_chain.sh
echo "[wrapper] elevating via NOPASSWD sudoers entry (/etc/sudoers.d/goad-esc8)"
exec sudo -n /usr/bin/bash "$SCRIPT"
