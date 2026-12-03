#!/usr/bin/env bash
set -euo pipefail
rm -rf "$HOME/.cache/app-build" dist
mkdir -p ~/.config/app && cp config.example.json ~/.config/app/config.json
sudo systemctl restart nginx || true
