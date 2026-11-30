#!/bin/sh
set -eu
if [ "$(id -u)" -ne 0 ] || [ "${SUDO_UID:-0}" -lt 1000 ]; then
    echo 'Run with sudo from the regular PTM account.' >&2
    exit 1
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
command -v mount.cifs >/dev/null || { echo 'Install cifs-utils first.' >&2; exit 1; }
install -d -m 0755 /usr/local/libexec/project-time-machine
install -o root -g root -m 0644 "$script_dir/../app/mount_broker.py" /usr/local/libexec/project-time-machine/mount_broker.py
install -d -o root -g root -m 0700 "/var/lib/ptm-mount-$SUDO_UID" "/mnt/ptm-mount-$SUDO_UID"
chmod 0711 "/mnt/ptm-mount-$SUDO_UID"
unit="/etc/systemd/system/ptm-mount-$SUDO_UID.service"
if [ -e "$unit" ] && ! head -n 1 "$unit" | grep -qx '# PTM mount broker'; then
    echo 'Refusing to replace an unrelated service.' >&2
    exit 1
fi
cat > "$unit" <<EOF
# PTM mount broker
[Unit]
Description=PTM restricted SMB mount broker for UID $SUDO_UID
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 -I /usr/local/libexec/project-time-machine/mount_broker.py --uid $SUDO_UID --gid $SUDO_GID
Restart=on-failure
UMask=0077
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$unit"
systemctl daemon-reload
systemctl enable --now "ptm-mount-$SUDO_UID.service"
