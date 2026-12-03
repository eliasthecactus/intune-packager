#!/bin/bash
# Build a Windows test image with Packer and import it into ip-vmhost.
#
#   sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso                     # -> win11-bare
#   sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso --variant runtimes  # -> win11-runtimes
#
# Options: --name NAME  --variant bare|runtimes  --edition "Windows 11 Pro"  --key PRODUCTKEY
#          --sha256 CHECKSUM  --locale en-US  --timezone "W. Europe Standard Time"
# Needs: the VM host setup script has run, Packer is installed (see README.md), about 70 GB free.
set -euo pipefail
cd "$(dirname "$0")"

ISO="" NAME="" VARIANT=bare EDITION="Windows 11 Enterprise Evaluation" KEY="" SHA="none" LOCALE=en-US TZ_NAME=UTC
while [ $# -gt 0 ]; do
  case "$1" in
    --iso) ISO=$2; shift 2;;
    --name) NAME=$2; shift 2;;
    --variant) VARIANT=$2; shift 2;;
    --edition) EDITION=$2; shift 2;;
    --key) KEY=$2; shift 2;;
    --sha256) SHA="sha256:$2"; shift 2;;
    --locale) LOCALE=$2; shift 2;;
    --timezone) TZ_NAME=$2; shift 2;;
    -h|--help) sed -n '2,10p' "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 1;;
  esac
done
die() { echo "ERROR: $*" >&2; exit 1; }
[ -n "$ISO" ] || die "--iso is required (Windows 11 ISO, evaluation media work)"
[ -f "$ISO" ] || die "$ISO not found"
case "$VARIANT" in bare|runtimes) ;; *) die "--variant must be bare or runtimes";; esac
NAME=${NAME:-win11-$VARIANT}
command -v packer >/dev/null || die "packer is not installed (see README.md)"
command -v ip-vmhost >/dev/null || die "ip-vmhost is not installed: run the runner setup script first"
[ -w /dev/kvm ] || die "no access to /dev/kvm (run as root or as a member of the group kvm)"

OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
[ -f "$OVMF_CODE" ] || { OVMF_CODE=/usr/share/OVMF/OVMF_CODE.fd; OVMF_VARS=/usr/share/OVMF/OVMF_VARS.fd; }
[ -f "$OVMF_CODE" ] || die "OVMF not found (apt install ovmf)"

WORK=${WORK:-/var/lib/ip-vmhost/build}
mkdir -p "$WORK/cache"
VIRTIO="$WORK/cache/virtio-win.iso"
if [ ! -f "$VIRTIO" ]; then
  echo "== Downloading the VirtIO drivers (virtio-win, stable)"
  curl -fL --retry 3 -o "$VIRTIO.part" https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso
  mv "$VIRTIO.part" "$VIRTIO"
fi

STAGE="$WORK/stage-$NAME"
OUT="$WORK/out-$NAME"
rm -rf "$STAGE" "$OUT"
mkdir -p "$STAGE"
xorriso -osirrox on -indev "$VIRTIO" \
  -extract /virtio-win-gt-x64.msi "$STAGE/virtio-win-gt-x64.msi" \
  -extract /guest-agent/qemu-ga-x86_64.msi "$STAGE/qemu-ga-x86_64.msi" >/dev/null 2>&1 \
  || die "could not extract the drivers from $VIRTIO (delete it to download it again)"
chmod u+w "$STAGE"/*.msi
cp setup.ps1 "$STAGE/"
PASSWORD=$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20 || true)

echo "== Building $NAME ($EDITION, $VARIANT). This takes 30-90 minutes."
packer init windows.pkr.hcl
packer build -var "iso_url=$ISO" -var "iso_checksum=$SHA" -var "output_dir=$OUT" -var "stage_dir=$STAGE" \
  -var "variant=$VARIANT" -var "image_name=$EDITION" -var "product_key=$KEY" -var "locale=$LOCALE" \
  -var "timezone=$TZ_NAME" -var "tester_password=$PASSWORD" -var "ovmf_code=$OVMF_CODE" -var "ovmf_vars=$OVMF_VARS" \
  windows.pkr.hcl

DESC="$EDITION, $VARIANT, built $(date +%Y-%m-%d)"
ip-vmhost image import "$NAME" "$OUT/disk.qcow2" --move --vars "$OUT/efivars.fd" --firmware-code "$OVMF_CODE" \
  --memory 4096 --cpus 2 --description "$DESC" --replace
rm -rf "$OUT" "$STAGE"
echo
echo "Image $NAME is ready. Admin account in it: tester / $PASSWORD. The standard user \"user\" logs on"
echo "automatically. The VMs are isolated and have no open ports, so the password is only needed if you ever"
echo "boot the image by hand."
