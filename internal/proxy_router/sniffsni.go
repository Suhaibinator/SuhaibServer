package proxy_router

import (
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

type SniSniffer struct {
	MaxReadSize int           // e.g., 65536
	Timeout     time.Duration // for the whole ClientHello, e.g., 5 * time.Second
}

// SniffSNI reads complete TLS records until the ClientHello is available.
// Return the original bytes, including record headers, for replay to the
// terminating server or passthrough origin.
func (s *SniSniffer) SniffSNI(conn net.Conn) (sni string, allData []byte, err error) {
	// Set the deadline once. Otherwise, a client that sends one small record at
	// a time could hold the connection for hours.
	if s.Timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(s.Timeout))
	}
	var header [5]byte
	var handshake []byte
	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return "", allData, fmt.Errorf("failed reading record header: %w", err)
		}

		size := int(header[3])<<8 | int(header[4])
		if size == 0 {
			return "", append(allData, header[:]...), fmt.Errorf("TLS record length is 0")
		}
		if len(allData)+len(header)+size > s.MaxReadSize {
			return "", append(allData, header[:]...), fmt.Errorf("too much data without completing ClientHello, possible attack")
		}

		// Read directly into the replay buffer, retaining only completed
		// payloads in allData in the event of a short read.
		allData = slices.Grow(allData, len(header)+size)
		allData = append(allData, header[:]...)
		end := len(allData) + size
		payload := allData[len(allData):end:end]
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", allData, fmt.Errorf("failed reading record payload: %w", err)
		}
		allData = allData[:end]
		if header[0] != 0x16 {
			return "", allData, fmt.Errorf("expected handshake record (type=0x16), got 0x%02x", header[0])
		}

		// Most handshakes fit in one record. Capping payload at end above
		// forces append to detach before joining fragments across headers.
		if handshake == nil {
			handshake = payload
		} else {
			handshake = append(handshake, payload...)
		}
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 0x01 {
			return "", allData, fmt.Errorf("not a ClientHello (handshake type=%d)", handshake[0])
		}
		msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if len(handshake) >= 4+msgLen {
			sni, err := parseSNI(handshake[:4+msgLen])
			if err != nil {
				return "", allData, fmt.Errorf("failed to parse SNI from ClientHello: %v", err)
			}
			return sni, allData, nil
		}
	}
}

// parseSNI attempts to parse the SNI from the *handshake portion*
// of the record data (the ClientHello message).
func parseSNI(handshake []byte) (string, error) {
	// handshake[0] is handshake type (must be 0x01 for ClientHello)
	// handshake[1..3] is length of the ClientHello message
	if len(handshake) < 4 {
		return "", fmt.Errorf("handshake too short to contain ClientHello header")
	}
	if handshake[0] != 0x01 {
		return "", fmt.Errorf("not a ClientHello (type=%d)", handshake[0])
	}

	// Next 3 bytes for totalLen
	totalLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if len(handshake) < 4+totalLen {
		return "", fmt.Errorf("incomplete ClientHello data (need %d, have %d)",
			4+totalLen, len(handshake))
	}

	// The actual ClientHello struct
	clientHelloData := handshake[4 : 4+totalLen]
	s := cryptobyte.String(clientHelloData)

	// Minimal parse. We skip a bunch of fields until we reach the extensions.
	// -------------------------------------
	// uint16 client_version
	// opaque random[32]
	if !s.Skip(2 + 32) {
		return "", fmt.Errorf("unable to skip client_version + random")
	}

	// session_id (length-prefixed by 1 byte)
	var sessionIDLen uint8
	if !s.ReadUint8(&sessionIDLen) {
		return "", fmt.Errorf("unable to read session_id length")
	}
	if !s.Skip(int(sessionIDLen)) {
		return "", fmt.Errorf("truncated session_id")
	}

	// cipher_suites (length-prefixed by 2 bytes)
	var cipherSuites cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&cipherSuites) {
		return "", fmt.Errorf("unable to read cipher_suites length")
	}
	// No extra skip needed here!

	// compression_methods (length-prefixed by 1 byte)
	var compressionLen uint8
	if !s.ReadUint8(&compressionLen) {
		return "", fmt.Errorf("unable to read compression_methods length")
	}
	if !s.Skip(int(compressionLen)) {
		return "", fmt.Errorf("truncated compression_methods")
	}

	// extensions (length-prefixed by 2 bytes)
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		// No extensions at all => no SNI
		return "", nil
	}

	// Now parse each extension
	var serverName string
	for len(exts) > 0 {
		var extType uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extType) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return "", fmt.Errorf("unable to read extension header")
		}

		// SNI extension = 0
		if extType == 0 {
			name, err := parseSNIExtension(extData)
			if err != nil {
				return "", fmt.Errorf("failed to parse SNI extension: %w", err)
			}
			serverName = name
			break // typically only one SNI extension
		}
	}

	return serverName, nil
}

// parseSNIExtension parses just the SNI extension data.
func parseSNIExtension(ext cryptobyte.String) (string, error) {
	// The extension data starts with a 2-byte length for the server_name_list
	var serverNameList cryptobyte.String
	if !ext.ReadUint16LengthPrefixed(&serverNameList) {
		return "", fmt.Errorf("could not read server_name_list length")
	}

	var hostname string
	for len(serverNameList) > 0 {
		var nameType uint8
		var nameData cryptobyte.String
		// Each entry:
		//   uint8 name_type
		//   uint16 name_length
		if !serverNameList.ReadUint8(&nameType) {
			return "", fmt.Errorf("could not read name_type")
		}
		if !serverNameList.ReadUint16LengthPrefixed(&nameData) {
			return "", fmt.Errorf("could not read host_name length")
		}

		if nameType == 0 {
			// SNI host_name
			hostname = string(nameData)
			// Typically only one SNI name
			break
		}
	}

	return hostname, nil
}
