# Runs a QEMU virtual machine inside a container, so the VM tests need only
# Docker and /dev/kvm on the host, not QEMU itself.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
    qemu-system-x86 qemu-utils cloud-image-utils openssh-client sshpass ca-certificates python3 && rm -rf /var/lib/apt/lists/*
