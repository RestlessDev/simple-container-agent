# Dev VM harness

`vm-test.sh` builds a throwaway libvirt/KVM VM (Ubuntu 24.04 cloud image; `VM_OS=debian12` exists too, but the installer refuses its Podman; second virtio disk for the XFS data volume), snapshots it clean, then runs unit, integration, smoke and e2e layers against it. See the `simple-container-agent-docs` repo for the sprint workflow docs.

    ./vm-test.sh preflight   # check host tools
    ./vm-test.sh test        # full repeatable pipeline
    ./vm-test.sh up | reset | ssh | logs | down

Environment: `VM_OS`, `VM_MEM_MB`, `VM_CPUS`, `VM_DATA_DISK_GB` (0 = no data disk), `SCA_SMOKE_LEVEL` (0-3), `KEEP_VM=1`, `LIBVIRT_URI`.
State (images, keys, logs) lives in `dev/.vm/` (gitignored).

## First-run notes
Record environment differences you hit here (libvirt permissions, os-variant names, network names).
