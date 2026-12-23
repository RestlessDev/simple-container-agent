# Dev VM harness

`vm-test.sh` builds a throwaway libvirt/KVM VM (Ubuntu 24.04 cloud image; `VM_OS=debian12` exists too, but the installer refuses its Podman; second virtio disk for the XFS data volume), snapshots it clean, then runs unit, integration, smoke and e2e layers against it. See the `simple-container-agent-docs` repo for the sprint workflow docs.

    ./vm-test.sh preflight   # check host tools
    ./vm-test.sh test        # full repeatable pipeline
    ./vm-test.sh up | reset | ssh | logs | down

Environment: `VM_OS`, `VM_MEM_MB`, `VM_CPUS`, `VM_DATA_DISK_GB` (0 = no data disk), `SCA_SMOKE_LEVEL` (0-3), `KEEP_VM=1`, `LIBVIRT_URI`, `REGISTRY_MIRROR`.

Docker Hub allows 100 anonymous pulls an hour, which one full e2e run can use up. The VM therefore pulls through a cache on this host: the podman container `sca-test-registry` (port `REGISTRY_CACHE_PORT`, 9446, on the libvirt network only), which fetches each image from Docker Hub once and keeps it in the volume of the same name. It is started when needed and survives `reset` and `down`; after a reboot the next install starts it again. Without podman, or when the cache cannot start, the VM pulls from Docker Hub. `REGISTRY_MIRROR=none` turns it off, `REGISTRY_MIRROR=<host>` uses another mirror. To remove it: `podman rm -f sca-test-registry && podman volume rm sca-test-registry`.

State (images, keys, logs) lives in `dev/.vm/` (gitignored).

## First-run notes
Record environment differences you hit here (libvirt permissions, os-variant names, network names).
