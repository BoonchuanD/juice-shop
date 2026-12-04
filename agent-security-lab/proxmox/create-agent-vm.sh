#!/usr/bin/env bash
# Create the agent VM shell on Proxmox (Windows). RUN ON THE PROXMOX HOST.
# This only provisions the VM hardware + attaches ISOs. Windows install, Falcon
# sensor, Claude Code and the lab workspace are MANUAL afterwards (see
# ../vm/windows-setup.md and ../vm/windows-setup.ps1).
set -euo pipefail

# ---- edit these ----
VMID="${VMID:-9002}"
NAME="${NAME:-lab-agent}"
NODE_STORAGE="${NODE_STORAGE:-local-lvm}"
ISO_STORAGE="${ISO_STORAGE:-local}"              # storage that holds your ISOs
BRIDGE="${BRIDGE:-vmbr0}"
CORES="${CORES:-4}"; MEM="${MEM:-8192}"; DISK_GB="${DISK_GB:-64}"
WIN_ISO="${WIN_ISO:-Win11_x64.iso}"              # filename in ISO_STORAGE (upload it first)
VIRTIO_ISO="${VIRTIO_ISO:-virtio-win.iso}"       # from fedorapeople virtio-win (for disk/net drivers)
OSTYPE="${OSTYPE:-win11}"                         # win10 | win11
# ---------------------

echo "[*] create Windows VM $VMID ($NAME)"
qm create "$VMID" --name "$NAME" --memory "$MEM" --cores "$CORES" \
  --net0 "virtio,bridge=$BRIDGE" --ostype "$OSTYPE" \
  --scsihw virtio-scsi-pci --scsi0 "${NODE_STORAGE}:${DISK_GB}" \
  --ide0 "${ISO_STORAGE}:iso/${WIN_ISO},media=cdrom" \
  --ide3 "${ISO_STORAGE}:iso/${VIRTIO_ISO},media=cdrom" \
  --boot order="ide0;scsi0"

if [ "$OSTYPE" = "win11" ]; then
  echo "[*] win11: add UEFI + TPM (required)"
  qm set "$VMID" --bios ovmf --machine q35 \
    --efidisk0 "${NODE_STORAGE}:1,efitype=4m,pre-enrolled-keys=1" \
    --tpmstate0 "${NODE_STORAGE}:1,version=v2.0"
fi

echo "[*] VM created but NOT started. Next (manual):"
echo "    1) start it, install Windows (load virtio SCSI driver from the virtio ISO at disk-select)"
echo "    2) install virtio guest tools + the QEMU guest agent"
echo "    3) install the Falcon sensor; register the Guardian collector; TURN OFF the"
echo "       'User Input and Response' toggle; enable the Claude Code hook (Falcon console)"
echo "    4) install Claude Code, then run ../vm/windows-setup.ps1"
echo "    5) point SINK_URL / JUICE_URL at the victim VM's IP"
