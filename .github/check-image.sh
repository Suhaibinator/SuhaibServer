#!/bin/bash
# Checks how a built image runs: as an unprivileged user that serves on ports 80
# and 443 as shipped, and with a clear error if it cannot read a private key.
#
# Usage: check-image.sh <image>
set -euo pipefail

image=$1
uid=65532
name=suhaibserver-check-$$
work=$(mktemp -d)
cleanup() {
  docker rm --force "$name" >/dev/null 2>&1 || true
  docker volume rm --force "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() {
  echo "FAILED: $*" >&2
  docker logs "$name" >&2 || true
  exit 1
}
equal() { [ "$2" = "$3" ] || fail "$1 is '$2', want '$3'"; }

mkdir "$work/certs" "$work/config"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=example.com \
  -addext subjectAltName=DNS:example.com \
  -keyout "$work/certs/example.com.key" -out "$work/certs/example.com.crt" 2>/dev/null
cat >"$work/config/config.yaml" <<'YAML'
HTTP3: true
Backends:
  - Hostname: example.com
    TerminateTLS: true
    TlsCertFile: example.com.crt
    TlsKeyFile: example.com.key
    OriginServer: 127.0.0.1
    OriginPort: "8080"
  - Hostname: acme.example.com
    TerminateTLS: true
    ACME:
      AcceptTerms: true
      CacheDir: /var/lib/suhaibserver/acme
    OriginServer: 127.0.0.1
    OriginPort: "8080"
YAML
chmod 755 "$work" "$work/certs" "$work/config"
chmod 644 "$work/certs/example.com.crt" "$work/config/config.yaml"
options=(
  --volume "$work/certs:/etc/certs:ro"
  --volume "$work/config:/etc/suhaibserver:ro"
  --volume "$name:/var/lib/suhaibserver/acme"
)
key_access() { # <owner:group> <mode>
  docker run --rm --user 0 --volume "$work/certs:/certs" "$image" \
    sh -c "chown $1 /certs/example.com.key && chmod $2 /certs/example.com.key"
}

equal "the user of the image" "$(docker inspect --format '{{.Config.User}}' "$image")" "$uid:$uid"
equal "the only place the user can write to" \
  "$(docker run --rm "$image" find / -xdev '(' -user "$uid" -o -group "$uid" -o -perm -0002 ! -type l ')' 2>/dev/null)" \
  /var/lib/suhaibserver/acme

key_access "0:$uid" 640
for hardening in "" "--read-only --cap-drop=ALL --security-opt=no-new-privileges"; do
  echo "Serving with a key that the group can read ${hardening:+and $hardening}"
  # shellcheck disable=SC2086 # The options are separate words.
  docker run --detach --name "$name" $hardening --publish 127.0.0.1::80 --publish 127.0.0.1::443 \
    "${options[@]}" "$image" >/dev/null
  docker exec --detach "$name" sh -c \
    'while :; do printf "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin" | nc -l -p 8080; done'
  equal "the user ID of the server" "$(docker exec "$name" awk '/^Uid:/ {print $2, $3, $4, $5}' /proc/1/status)" \
    "$uid $uid $uid $uid"
  http=$(docker port "$name" 80/tcp) https=$(docker port "$name" 443/tcp)
  get=(curl --noproxy '*' --silent --show-error --max-time 5 --retry 10 --retry-delay 1 --retry-all-errors)
  equal "the response on port 80" \
    "$("${get[@]}" --header 'Host: example.com' --write-out '%{http_code} %{redirect_url}' --output /dev/null "http://$http/")" \
    "301 https://example.com/"
  equal "the response on port 443" \
    "$("${get[@]}" --fail --cacert "$work/certs/example.com.crt" --connect-to "example.com:443:$https" https://example.com/)" \
    origin
  docker rm --force "$name" >/dev/null
done

echo "Refusing a key that only root can read"
key_access 0:0 600
for command in "SuhaibServer /etc/suhaibserver/config.yaml" "SuhaibServer --validate /etc/suhaibserver/config.yaml"; do
  # shellcheck disable=SC2086
  if output=$(timeout 30 docker run --rm --name "$name" "${options[@]}" "$image" $command 2>&1); then
    fail "'$command' succeeded: $output"
  fi
  for want in "open /etc/certs/example.com.key: permission denied" "UID $uid" docs/docker.md; do
    [[ $output == *"$want"* ]] || fail "'$command' printed '$output', want '$want'"
  done
done
echo "$output"
echo OK
