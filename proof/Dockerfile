# A throwaway Linux computer with a running systemd. prove.py runs every "read-only" command in it.
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      cups-client curl dbus iproute2 kmod lsof net-tools nginx-light pciutils procps python3 strace systemd \
      udev usbutils util-linux \
    && sed -i '/\[::\]/d' /etc/nginx/sites-available/default \
    && rm -rf /var/lib/apt/lists/*
# On cgroup v2, Docker mounts this read-only and systemd needs to write to it. It is private to the container.
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup 2>/dev/null; exec /lib/systemd/systemd"]
