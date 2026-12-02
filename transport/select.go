package transport

// ChooseProto picks the transport for a request of size bytes (RFC 3261
// §18.1.1): TCP when the request is within 200 bytes of the path MTU (size >=
// mtu-200), or, when the MTU is unknown (mtu <= 0), when it is over 1300
// bytes; UDP otherwise (TCP-012).
func ChooseProto(size, mtu int) Proto {
	if mtu > 0 {
		if size >= mtu-200 {
			return ProtoTCP
		}
		return ProtoUDP
	}
	if size > 1300 {
		return ProtoTCP
	}
	return ProtoUDP
}
