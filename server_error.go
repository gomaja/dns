//go:build !plan9

package dns

import (
	"errors"
	"net"
	"strings"
	"syscall"
)

// ECONNRESET is transient only for accept and datagram reads; a dead stream
// returns it forever.
func retryableSocketError(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) {
		var op *net.OpError
		return errors.As(err, &op) && (op.Op == "accept" || strings.HasPrefix(op.Net, "udp"))
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}
