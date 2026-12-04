#!/usr/bin/env bash
# Create the victim VM on Proxmox (Debian cloud image + cloud-init).
# RUN THIS ON THE PROXMOX HOST (it uses qm / pvesm). Review the vars first.
set -euo pipefail

# ---- edit these for your Proxmox ----
VMID="${VMID:-9001}"
NAME="${NAME:-lab-victim}"
NODE_STORAGE="${NODE_STORAGE:-local-lvm}"       # where the VM disk lives
SNIPPET_STORAGE="${SNIPPET_STORAGE:-local}"      # must have "Snippets" content type enabled
BRIDGE="${BRIDGE:-vmbr0}"                         # ideally an isolated lab bridge/VLAN
CORES="${CORES:-2}"; MEM="${MEM:-4096}"; DISK_GB="${DISK_GB:-16}"
CIUSER="${CIUSER:-labadmin}"
SSHKEYS="${SSHKEYS:-$HOME/.ssh/authorized_keys}" # pubkey(s) for SSH into the victim
IMG_URL="${IMG_URL:-https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2}"
# -------------------------------------

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="/tmp/$(basename "$IMG_URL")"

echo "[*] fetch cloud image"
[ -f "$IMG" ] || wget -qO "$IMG" "$IMG_URL"

echo "[*] place cloud-init snippet"
# resolve the snippet storage path (usually /var/lib/vz/snippets for 'local')
SNIP_DIR="$(pvesm path ${SNIPPET_STORAGE}:snippets 2>/dev/null || echo /var/lib/vz/snippets)"
mkdir -p "$SNIP_DIR"
cp "$HERE/victim-cloud-init.yaml" "$SNIP_DIR/victim-cloud-init.yaml"

echo "[*] create VM $VMID ($NAME)"
qm create "$VMID" --name "$NAME" --memory "$MEM" --cores "$CORES" \
  --net0 "virtio,bridge=$BRIDGE" --ostype l26 --agent enabled=1
qm importdisk "$VMID" "$IMG" "$NODE_STORAGE"
qm set "$VMID" --scsihw virtio-scsi-pci --scsi0 "${NODE_STORAGE}:vm-${VMID}-disk-0"
qm set "$VMID" --ide2 "${NODE_STORAGE}:cloudinit"
qm set "$VMID" --boot order=scsi0 --serial0 socket --vga serial0
qm set "$VMID" --ciuser "$CIUSER" --sshkeys "$SSHKEYS" --ipconfig0 ip=dhcp
qm set "$VMID" --cicustom "user=${SNIPPET_STORAGE}:snippets/victim-cloud-init.yaml"
qm resize "$VMID" scsi0 "${DISK_GB}G"

echo "[*] start"
qm start "$VMID"
echo "[*] done. find its IP with: qm guest cmd $VMID network-get-interfaces  (or your DHCP leases)"
echo "    then on the agent VM set SINK_URL=http://<ip>:8080 and JUICE_URL=http://<ip>:3000"
