#!/bin/bash
# Intune Packager VM host setup for "@@NAME@@"
#
# Run once as root on a Debian 12/13 or Ubuntu 22.04+ machine with KVM:   sudo bash setup.sh
# Running it again updates ip-vmhost and the settings; images and runs are kept. Review it before running.
#
# What it does:
#   1. installs QEMU/KVM, OVMF (UEFI), swtpm, xorriso and libvirt (only for the VM network)
#   2. creates the system user @@USER@@ (group kvm) with /var/lib/ip-vmhost for images and runs
#   3. installs /usr/local/bin/ip-vmhost and /etc/ip-vmhost.json
#   4. allows the packager's SSH key for @@USER@@, restricted to "ip-vmhost" commands (no shell, no forwarding)
#   5. creates the isolated VM network ipr-isolated (@@NET@@.0/24, NAT to the internet; LAN, link-local and this
#      host are blocked by nftables, except DHCP and DNS)
set -euo pipefail

RUNNER_USER='@@USER@@'
PUBLIC_KEY='@@PUBLIC_KEY@@'
NET='@@NET@@'                 # first three octets of the VM network, must not exist in your LAN
MAX_PARALLEL=@@PARALLEL@@
BRIDGE=virbr-ipr
DATA=/var/lib/ip-vmhost

die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root: sudo bash $0"
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in *" debian "*|*" ubuntu "*) ;; *) die "Debian or Ubuntu expected, found ${PRETTY_NAME:-unknown}";; esac
[ "$(uname -m)" = x86_64 ] || die "an x86_64 host is needed for Windows x64 VMs"
if [ ! -e /dev/kvm ]; then
  die "/dev/kvm is missing: enable VT-x/AMD-V in the BIOS, or nested virtualisation if this host is itself a VM (Proxmox: CPU type host)"
fi

echo "== 1/5 Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools xorriso \
  python3 libvirt-daemon-system dnsmasq-base nftables openssh-server ca-certificates
HELPER=/usr/lib/qemu/qemu-bridge-helper
[ -x "$HELPER" ] || die "$HELPER not found"
# VMs join the bridge through the setuid helper, so QEMU itself never needs root
dpkg-statoverride --list "$HELPER" >/dev/null 2>&1 || dpkg-statoverride --update --add root root 4755 "$HELPER"
mkdir -p /etc/qemu
touch /etc/qemu/bridge.conf
grep -qx "allow $BRIDGE" /etc/qemu/bridge.conf || echo "allow $BRIDGE" >> /etc/qemu/bridge.conf
chmod 0644 /etc/qemu/bridge.conf

echo "== 2/5 User $RUNNER_USER"
if ! id "$RUNNER_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA" --create-home --shell /bin/sh --comment "Intune Packager VM host" "$RUNNER_USER"
fi
usermod -p '*' "$RUNNER_USER"     # no password, but not locked: key login works with every sshd setting
usermod -aG kvm "$RUNNER_USER"
install -d -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0750 "$DATA" "$DATA/images" "$DATA/runs"

echo "== 3/5 ip-vmhost"
cat > /usr/local/bin/ip-vmhost.new <<'IP_VMHOST_EOF'
@@HELPER@@
IP_VMHOST_EOF
chmod 0755 /usr/local/bin/ip-vmhost.new
mv /usr/local/bin/ip-vmhost.new /usr/local/bin/ip-vmhost
cat > /etc/ip-vmhost.json <<EOF
{
  "data_dir": "$DATA",
  "bridge": "$BRIDGE",
  "max_parallel": $MAX_PARALLEL,
  "bridge_helper": "$HELPER"
}
EOF
chmod 0644 /etc/ip-vmhost.json

echo "== 4/5 SSH key of the packager"
install -d -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0700 "$DATA/.ssh"
echo "restrict,command=\"/usr/local/bin/ip-vmhost ssh\" $PUBLIC_KEY" > "$DATA/.ssh/authorized_keys"
chown "$RUNNER_USER:$RUNNER_USER" "$DATA/.ssh/authorized_keys"
chmod 0600 "$DATA/.ssh/authorized_keys"
systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1 || true

echo "== 5/5 Isolated VM network"
systemctl enable --now libvirtd >/dev/null 2>&1 || systemctl enable --now virtnetworkd >/dev/null 2>&1 || true
NET_XML=$(mktemp)
cat > "$NET_XML" <<EOF
<network>
  <name>ipr-isolated</name>
  <forward mode='nat'/>
  <bridge name='$BRIDGE' stp='on' delay='0'/>
  <ip address='$NET.1' netmask='255.255.255.0'>
    <dhcp><range start='$NET.100' end='$NET.250'/></dhcp>
  </ip>
</network>
EOF
if virsh -q net-info ipr-isolated >/dev/null 2>&1; then
  if ! virsh net-dumpxml ipr-isolated | grep -q "address='$NET.1'"; then
    virsh -q net-destroy ipr-isolated >/dev/null 2>&1 || true
    virsh -q net-undefine ipr-isolated
    virsh -q net-define "$NET_XML"
  fi
else
  virsh -q net-define "$NET_XML"
fi
rm -f "$NET_XML"
virsh -q net-autostart ipr-isolated
virsh -q net-start ipr-isolated 2>/dev/null || true

mkdir -p /etc/ip-vmhost
cat > /etc/ip-vmhost/firewall.nft <<EOF
# Test VMs may reach the internet, nothing else. Managed by the Intune Packager setup script.
add table inet ip_vmhost
delete table inet ip_vmhost
table inet ip_vmhost {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "$BRIDGE" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4 } drop
    iifname "$BRIDGE" meta nfproto ipv6 drop
  }
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$BRIDGE" udp dport { 53, 67 } accept
    iifname "$BRIDGE" tcp dport 53 accept
    iifname "$BRIDGE" ct state established,related accept
    iifname "$BRIDGE" drop
  }
}
EOF
cat > /etc/systemd/system/ip-vmhost-firewall.service <<EOF
[Unit]
Description=Intune Packager: isolate the test VM network
After=network-online.target libvirtd.service virtnetworkd.service nftables.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/ip-vmhost/firewall.nft
ExecStop=/usr/sbin/nft delete table inet ip_vmhost

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable ip-vmhost-firewall.service >/dev/null
systemctl restart ip-vmhost-firewall.service

echo
su -s /bin/sh "$RUNNER_USER" -c "/usr/local/bin/ip-vmhost doctor" || true
echo
echo "SSH host key fingerprints of this machine (compare with the packager after 'Test connection'):"
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
echo
echo "Next: build a Windows image (vmhost/packer/build.sh in the intune-packager repository) or import one:"
echo "  sudo ip-vmhost image import win11-bare /path/disk.qcow2 --vars /path/efivars.fd"
echo "Then 'Test connection' in the packager."
