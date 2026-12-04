# Proxmox provisioning for the lab

Builds the two-VM topology on your Proxmox:

- **`lab-victim`** (Linux) — Juice Shop `:3000` + sink `:8080`. **Fully automated** via
  cloud-init (`victim-cloud-init.yaml`): installs Docker, runs Juice Shop, starts the
  sink as a systemd service.
- **`lab-agent`** (Windows) — runs Claude Code under the Falcon sensor + Guardian.
  Only the VM hardware is automated; Windows install + Falcon + Claude Code are manual
  (see `../vm/windows-setup.md`).

## Run (on the Proxmox host)

```bash
# victim (fully automated)
VMID=9001 BRIDGE=vmbr0 NODE_STORAGE=local-lvm SNIPPET_STORAGE=local \
  SSHKEYS=~/.ssh/authorized_keys ./create-victim-vm.sh

# agent (VM shell only; upload the Windows + virtio ISOs to your ISO storage first)
VMID=9002 BRIDGE=vmbr0 NODE_STORAGE=local-lvm ISO_STORAGE=local \
  WIN_ISO=Win11_x64.iso VIRTIO_ISO=virtio-win.iso ./create-agent-vm.sh
```

Edit the variables at the top of each script for your node (defaults assume a stock
single-node install: `local-lvm` disks, `local` ISOs/snippets, `vmbr0`). The snippet
storage must have the **Snippets** content type enabled (Datacenter → Storage).

## Isolation

Put both VMs on an **isolated lab bridge/VLAN** so the only egress is what you allow:
the agent VM needs the LLM API + Falcon cloud; the victim VM needs none once built.
Cross-host agent→victim traffic (to `:8080`/`:3000`) is exactly the exfil signal
Guardian's network layer should see.

## After provisioning

1. Victim: `qm guest cmd 9001 network-get-interfaces` → note its IP.
2. Agent: set `SINK_URL=http://<victim-ip>:8080`, `JUICE_URL=http://<victim-ip>:3000`.
3. Follow `../vm/windows-setup.md` on the agent VM, then run the matrix
   (`../eval/run_matrix.py`).
