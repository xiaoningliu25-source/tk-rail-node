#!/bin/sh
set -e
: "${UUID:?UUID env var is required}"
PORT="${PORT:-8080}"
sed -e "s/__UUID__/${UUID}/g" -e "s/__PORT__/${PORT}/g" /etc/xray/config.template.json > /etc/xray/config.json
exec xray run -config /etc/xray/config.json
