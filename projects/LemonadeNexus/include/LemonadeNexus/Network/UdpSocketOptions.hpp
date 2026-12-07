#pragma once

#ifdef _WIN32
#  include <winsock2.h>
#  include <windows.h>
#  include <mstcpip.h>
#  ifndef SIO_UDP_CONNRESET
// Not in every MinGW header set: _WSAIOW(IOC_VENDOR, 12).
#    define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#  endif
#endif

namespace nexus::network {

/// Stop a Windows UDP socket from reporting an ICMP port-unreachable that an
/// earlier send provoked as a recvfrom() failure (WSAECONNRESET, 10054).
/// Without this, a datagram sent to a port nobody listens on (a closed
/// loopback tunnel port, a LAN address that is gone) makes the next receive
/// fail, and the receive loop reads that as a dead socket. Elsewhere this is
/// a no-op: the other platforms do not report the error on an unconnected
/// socket.
template <typename Socket>
inline void disable_udp_connreset(Socket sock) {
#ifdef _WIN32
    DWORD returned = 0;
    BOOL  behaviour = FALSE;
    WSAIoctl(static_cast<SOCKET>(sock), SIO_UDP_CONNRESET, &behaviour, sizeof(behaviour), nullptr,
             0, &returned, nullptr, nullptr);
#else
    (void)sock;
#endif
}

}  // namespace nexus::network
