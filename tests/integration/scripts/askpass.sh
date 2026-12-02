#!/bin/sh
# SSH_ASKPASS helper for the lab host password (read from secrets/hosts.env).
. "$(dirname "$0")/../secrets/hosts.env"
echo "$B_PASSWORD"
