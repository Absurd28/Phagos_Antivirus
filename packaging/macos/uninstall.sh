#!/bin/sh
# Remove Phagos from this Mac:
#   sudo /Applications/Phagos.app/Contents/Resources/uninstall.sh
# The history and quarantine stay in /Library/Application Support/Phagos (delete that folder to remove them).
if [ "$(id -u)" -ne 0 ]; then
  echo "Run it with sudo." >&2
  exit 1
fi
launchctl bootout system/io.github.absurd28.phagos 2>/dev/null || true
for uid in $(dscl . -list /Users UniqueID | awk '$2 >= 500 {print $2}'); do
  launchctl bootout "gui/$uid/io.github.absurd28.phagos.agent" 2>/dev/null || true
done
# bootout returns while launchd is still taking the daemon down: wait until it is gone
i=0
while launchctl print system/io.github.absurd28.phagos >/dev/null 2>&1 && [ $i -lt 30 ]; do
  sleep 0.5
  i=$((i + 1))
done
pkill -f "/Applications/Phagos.app/Contents/MacOS/phagos" 2>/dev/null || true
rm -f /Library/LaunchDaemons/io.github.absurd28.phagos.plist /Library/LaunchAgents/io.github.absurd28.phagos.agent.plist
rm -rf /Applications/Phagos.app
pkgutil --forget io.github.absurd28.phagos >/dev/null 2>&1 || true
echo "Phagos is removed. Its history and quarantine stay in /Library/Application Support/Phagos."
