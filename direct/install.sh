#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 2 ]]; then
    echo "Usage: bash install.sh SUBNET_OCID IMAGE_OCID" >&2
    exit 2
fi
[[ "$1" == ocid1.subnet.oc1.eu-frankfurt-1.* && "$2" == ocid1.image.oc1.eu-frankfurt-1.* ]] || {
    echo "Expected Frankfurt subnet and image OCIDs." >&2; exit 2;
}
[[ $EUID != 0 ]] || { echo "Run as ubuntu, not root." >&2; exit 2; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
PY="$HOME/oci-env/bin/python"
"$PY" -c 'import oci; print("OCI SDK:", oci.__version__)'
if systemctl --user is-active --quiet oracle-hunter.service; then
    echo "Hunter is active. Stop before installation/update." >&2; exit 2
fi
CFG="$HOME/.config/oracle-hunter"
APP="$HOME/.local/share/oracle-hunter"
install -d -m 700 "$CFG" "$APP" "$HOME/.local/state/oracle-hunter"
install -d -m 700 "$HOME/.config/systemd/user"
"$PY" - "$1" "$2" "$CFG" <<'PY'
import json, sys
from pathlib import Path
subnet, image, directory = sys.argv[1:]
cfg = Path(directory)
settings = {"subnet": subnet, "image": image}
path = cfg/"config.json"
if path.exists() and json.loads(path.read_text()) != settings:
    sys.exit("Existing config differs; inspect pending state before changing it.")
path.write_text(json.dumps(settings, indent=2)+"\n")
key = cfg/"ssh.pub"
if not key.exists():
    lines = [line for line in (Path.home()/".ssh/authorized_keys").read_text().splitlines()
             if line.startswith(("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-"))]
    if len(lines) != 1:
        sys.exit("Expected exactly one plain authorized SSH public key; create "+str(key)+" manually.")
    key.write_text(lines[0]+"\n")
PY
install -m 600 hunter.py "$APP/hunter.py"
if [[ ! -e "$CFG/telegram.env" ]]; then
    printf '# TELEGRAM_BOT_TOKEN=\n# TELEGRAM_CHAT_ID=\n# TELEGRAM_THREAD_ID=\n' > "$CFG/telegram.env"
fi
chmod 600 "$CFG/"*.json "$CFG/ssh.pub" "$CFG/telegram.env"
# Read-only test; do not install the service if the API check fails.
"$PY" "$APP/hunter.py"
install -m 644 oracle-hunter.service "$HOME/.config/systemd/user/oracle-hunter.service"
systemctl --user daemon-reload
echo "Installed, NOT started. Disable old GitHub workflow and verify all OCI Apply jobs finished first."
echo "Then enable lingering: sudo loginctl enable-linger $USER"
echo "Start explicitly: systemctl --user enable --now oracle-hunter.service"
