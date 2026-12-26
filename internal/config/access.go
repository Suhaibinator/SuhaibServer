package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const accessDocs = "https://github.com/Suhaibinator/SuhaibServer/blob/main/docs/docker.md"

// The advice for ExplainPermission. The sentences start with the user.
const (
	NeedsRead = "must be able to read this file and enter its directory. " +
		"Allow that with the file's group or an ACL, not by making a private key readable by everyone"
	NeedsOwnership = "must own this directory and everything in it, because it stores certificates and private keys there"
	NeedsPort      = "is not allowed to use this port. " +
		"Lower the sysctl net.ipv4.ip_unprivileged_port_start or, outside a container, grant CAP_NET_BIND_SERVICE"
)

// ExplainPermission adds the user of the process and what it needs to an error
// that says "permission denied". Such errors are common after a change of the
// user, and name only the file.
func ExplainPermission(err error, needs string) error {
	uid := os.Geteuid()
	if !errors.Is(err, fs.ErrPermission) || uid < 0 { // Windows has no user IDs.
		return err
	}
	return fmt.Errorf("%w. The server runs as UID %d and GID %d, which %s. See %s", err, uid, os.Getegid(), needs, accessDocs)
}
