import asyncio
from asyncio import DatagramProtocol, Protocol, StreamReader, StreamWriter

class UDPProtocol(Protocol):
	def __init__(self, in_queue:asyncio.Queue):
		self.in_queue = in_queue
		self.socket = None

	def connection_made(self, transport):
		self.socket = transport.get_extra_info('socket')
		self.transport = transport
	
	def datagram_received(self, data, addr):
		self.in_queue.put_nowait((self.socket, data, addr))

	def connection_lost(self, exc):
		self.in_queue.put_nowait((None, exc))



# ---------------------------------------------------------------------------
# ADSCAN: arrival-interface aware datagram endpoint (do not remove).
#
# asyncio's datagram transport reads with ``recvfrom``, which drops the
# ancillary data, so a responder cannot tell on which interface a datagram
# arrived. A name-resolution responder that serves ONE interface needs that
# answer for every datagram: a socket bound to the wildcard address receives
# what arrives on every interface of the host. This endpoint reads with
# ``recvmsg`` on a socket that has ``IP_PKTINFO`` enabled and queues
# ``(socket, data, addr, arrival_ifindex)``; ``arrival_ifindex`` is ``None``
# when the kernel attached no packet info, which a consumer must treat as
# "arrival interface unknown".
# ---------------------------------------------------------------------------

_IP_PKTINFO = 8  # linux/in.h; ``socket.IP_PKTINFO`` is not exported everywhere


_IPV6_PKTINFO = 50  # linux/in6.h


def arrival_ifindex(ancdata):
	"""Index of the interface a datagram arrived on, from ``recvmsg`` ancillary data.

	Reads IPv4 packet info (``IP_PKTINFO``) and IPv6 packet info
	(``IPV6_PKTINFO``, enabled with ``IPV6_RECVPKTINFO``).
	"""
	import socket
	import struct
	pktinfo = getattr(socket, 'IP_PKTINFO', _IP_PKTINFO)
	pktinfo6 = getattr(socket, 'IPV6_PKTINFO', _IPV6_PKTINFO)
	for item in ancdata or ():
		try:
			level, ctype, cdata = item
		except (TypeError, ValueError):
			continue
		index = None
		if level == socket.IPPROTO_IP and ctype == pktinfo and len(cdata) >= 4:
			# struct in_pktinfo { int ipi_ifindex; in_addr ipi_spec_dst; in_addr ipi_addr; }
			index = struct.unpack('@i', bytes(cdata[:4]))[0]
		elif level == socket.IPPROTO_IPV6 and ctype == pktinfo6 and len(cdata) >= 20:
			# struct in6_pktinfo { in6_addr ipi6_addr; unsigned int ipi6_ifindex; }
			index = struct.unpack('@I', bytes(cdata[16:20]))[0]
		if index is not None:
			return index if index > 0 else None
	return None


class PktInfoUDPEndpoint:
	"""Transport-and-protocol stand-in that reports each datagram's arrival interface."""

	MAX_DATAGRAMS_PER_WAKE = 64
	ANCILLARY_BUFFER = 256

	def __init__(self, sock, in_queue:asyncio.Queue):
		self.socket = sock
		self.in_queue = in_queue
		self._loop = None
		self._fileno = None
		self._closed = False

	def attach(self, loop):
		"""Start reading. Raises ``NotImplementedError`` on a loop without readers."""
		fileno = self.socket.fileno()
		loop.add_reader(fileno, self._on_readable)
		self._loop = loop
		self._fileno = fileno

	def _on_readable(self):
		for _ in range(self.MAX_DATAGRAMS_PER_WAKE):
			if self._closed:
				return
			try:
				data, ancdata, _flags, addr = self.socket.recvmsg(65535, self.ANCILLARY_BUFFER)
			except (BlockingIOError, InterruptedError):
				return
			except OSError as exc:
				self.close()
				self.in_queue.put_nowait((None, exc))
				return
			self.in_queue.put_nowait((self.socket, data, addr, arrival_ifindex(ancdata)))

	def is_closing(self):
		return self._closed

	def close(self):
		if self._closed:
			return
		self._closed = True
		if self._loop is not None and self._fileno is not None:
			try:
				self._loop.remove_reader(self._fileno)
			except Exception:
				pass
		try:
			self.socket.close()
		except Exception:
			pass
