# Run in a container

The [README](../README.md#run-with-docker) has complete commands. This page
explains what the container needs from the host.

- **User:** UID and GID 65532, unprivileged. See [file permissions](#file-permissions),
  also if you [upgrade from an image that ran as root](#upgrade-from-an-image-that-ran-as-root).
- **Configuration:** a [directory](#configuration-directory) with `config.yaml`, mounted at `/etc/suhaibserver`.
- **Certificates:** mounted at `/etc/certs`, unless you set `CertsPath` or use absolute paths.
- **Automatic certificates:** a volume at `/var/lib/suhaibserver/acme`.
- **Time to stop:** 35 seconds, with `--stop-timeout 35` or `stop_grace_period: 35s`.

## File permissions

The server does not run as root, so that a compromised process has as few rights
as possible. The host needs no account with the number 65532. The server must be
able to read the configuration, the certificates, the private keys and the CA
files. If it cannot, it does not start, and the error names the file.

Private keys are usually the only files that not everyone can read. Keep it that
way and give access in one of these ways.

**Make 65532 the group of the key**, if no other program needs the group that it has now:

```sh
chgrp 65532 /etc/nginx/ssl/example.com.key
chmod 640 /etc/nginx/ssl/example.com.key
```

**Use the group that the key has.** Add its number to the server's groups with
`docker run --group-add 115` or, in Compose, `group_add: ["115"]`. The command
`stat -c %g /etc/nginx/ssl/example.com.key` prints it. The mode must include read
access for the group.

**Add an access control list**, which leaves the owner and the group alone:

```sh
setfacl -m u:65532:r /etc/nginx/ssl/example.com.key
```

`ls -l` then shows `-rw-r-----+`, although the group cannot read the file. Do not
run `chmod 600` on it afterwards, because that turns the entry off.

If the directory is closed to other users, for example with mode 700, the server
also has to be allowed to enter it, as with `setfacl -m u:65532:x /etc/nginx/ssl`.

A renewed key is a new file and needs the same access again. See
[reloads](reload.md#replace-certificates).

Check the result with the image itself. It uses no ports, so this also works
while another container is running:

```sh
docker run --rm \
  -v /etc/nginx/ssl:/etc/certs:ro -v "$PWD/config:/etc/suhaibserver:ro" \
  ghcr.io/suhaibinator/suhaibserver:latest \
  SuhaibServer --validate /etc/suhaibserver/config.yaml
```

Certificates from [ACME](acme.md) are written by the server, so it must own their
directory. A new named volume at `/var/lib/suhaibserver/acme` gets the right owner
by itself. For a directory of the host, a volume from an earlier version or a
different path in the container, [set the owner](acme.md#storage-in-a-container).

Two special cases:

- With rootless Docker or `userns-remap`, the server's UID and GID have other numbers
  on the host. Use those in the commands for the host. To find them, run
  `ps -o uid,gid -p "$(docker inspect -f '{{.State.Pid}}' <container>)"` while a
  container of the image is running, for example one started with the command `sleep 60`.
- With SELinux, containers usually cannot read a directory of the host unless it is
  mounted with the option `z` or `Z`, whatever its permissions are.

In Kubernetes, `fsGroup: 65532` in the pod's `securityContext` gives the server
access to secrets and volumes, and `runAsNonRoot: true` works. Set
`terminationGracePeriodSeconds: 35`.

## Upgrade from an image that ran as root

Earlier images ran as root and could read every file. The first two steps do not
disturb a server that is still running.

1. Give UID 65532 access to the private keys, as described [above](#file-permissions).
   If a script renews them, change it too.
2. Pull the new image and run the check above. The next step takes care of an error
   about `ACME.CacheDir`.
3. If you use ACME, stop the server and [change the owner of its storage](acme.md#storage-in-a-container).
   Then run the check again with this volume.
4. If you use host networking, Podman or Kubernetes, see [ports](#ports-80-and-443).
5. Start the new image. If you mount `config.yaml` itself, change that to its
   [directory](#configuration-directory). With `ReusePort` and host networking,
   stop all old containers first, because only processes with the same user ID can
   share a port.

If you cannot change permissions right away, `--user 0:0` (in Compose,
`user: "0:0"`) runs the server as root as before. Remove it once you have.

If you build an image of your own on top of this one, steps such as `RUN apk add`
need `USER root` before them. Put `USER 65532:65532` after them.

This user cannot write to `/tmp`. The server does not need it, but hooks of your own
may, for example if they call `ParseMultipartForm`. Mount a directory there, for
example with `--tmpfs /tmp`.

## Ports 80 and 443

Since version 20.10, Docker lets every user listen on these ports in a container with
a network of its own, so published ports work without further settings. Otherwise, the
system may reserve ports below 1024 for root, and the server reports
`bind: permission denied`:

- With host networking, set `net.ipv4.ip_unprivileged_port_start=80` with `sysctl` on
  the host. This allows all its users to listen on port 80 and above.
- In older versions of Docker, in Podman and in Kubernetes, set the same sysctl for the
  container or pod if it is needed, for example with
  `--sysctl net.ipv4.ip_unprivileged_port_start=80`.

Adding the capability `NET_BIND_SERVICE` has no effect, because Docker does not pass
it on to unprivileged users. The program could have it as a file capability, but
would then not start at all with `--cap-drop=ALL`. The server needs no capabilities,
so this option is a good idea, and so are `--read-only` and
`--security-opt=no-new-privileges`. With `--read-only`, automatic certificates need a
[volume](acme.md#storage-in-a-container). Without one, the server starts and logs a
warning, but gets no certificate. `--validate` does not show this.

## Configuration directory

Mount the directory that contains `config.yaml`, not the file. Docker ties a single
file to the container when it starts. Editors and scripts usually replace a file
instead of changing it, and the container then keeps the old one. A
[reload](reload.md) succeeds but applies nothing, not even a stricter mTLS policy.
Configs in Compose files are mounted as single files as well. In Swarm, they cannot
change at all, so update the service instead of reloading.
