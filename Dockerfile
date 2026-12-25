# syntax=docker/dockerfile:1

###
# 1) Builder stage
###
FROM golang:1.27.5-alpine3.24 AS builder

WORKDIR /app

# Copy go.mod and go.sum first to cache module downloads
COPY go.mod go.sum ./
RUN go mod download

# Copy the rest of your application source
COPY . .

# Build your Go application. Adjust paths as needed.
# For example, if your main.go is in /cmd, specify that path:
RUN go build -o /go-bin/SuhaibServer ./cmd/main.go

###
# 2) Final runtime stage
###
FROM alpine:3.25 AS final

# Copy the compiled binary from the builder stage into this minimal image
COPY --from=builder /go-bin/SuhaibServer /usr/local/bin/SuhaibServer

# We do NOT copy a config file here. Mount a directory with config.yaml at
# /etc/suhaibserver, or provide the file as a Docker Swarm config.

# Run as an unprivileged user. Operators give this number access to their keys and
# volumes, so it must not change, and Kubernetes cannot check a name. See
# docs/docker.md.
#
# The user can only write to the directory for ACME certificates. Docker gives new
# volumes that are mounted there the same owner.
#
# Docker allows every user to listen on ports 80 and 443. The binary does not get
# the capability for that, because it could not start with --cap-drop=ALL then.
RUN install -d -m 0700 -o 65532 -g 65532 /var/lib/suhaibserver/acme \
    && chmod go-w /tmp /var/tmp
USER 65532:65532

# If the app listens on 443 (typical for TLS), expose it
EXPOSE 443

# By default, run SuhaibServer with the config file assumed to be at
# /etc/suhaibserver/config.yaml.
CMD ["/usr/local/bin/SuhaibServer", "/etc/suhaibserver/config.yaml"]
