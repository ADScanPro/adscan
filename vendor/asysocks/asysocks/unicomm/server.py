# this is experimental!
import asyncio
import copy
import ssl
import platform
import traceback
from typing import Callable
from asysocks.unicomm.protocol.socks5 import SOCKS5Method, SOCKS5Nego, SOCKS5NegoReply, SOCKS5PlainAuth, \
	SOCKS5AuthFailed, SOCKS5PlainAuthReply, SOCKS5ReplyType, SOCKS5Request, SOCKS5Reply, \
	SOCKS5ServerErrorReply


from asysocks.unicomm.common.target import UniTarget, UniProto
from asysocks.unicomm.common.proxy import UniProxyProto, UniProxyTarget
from asysocks.unicomm.common.packetizers import Packetizer, StreamPacketizer
from asysocks.unicomm.common.packetizers.ssl import PacketizerSSL
from asysocks.unicomm.common.connection import UniConnection, UniUDPConnection
from asysocks.unicomm import logger
from asysocks.unicomm.client import UniClient
from asysocks.unicomm.protocol.server.udp import UDPProtocol, PktInfoUDPEndpoint
import ipaddress


class ProxyChainError(Exception):
	def __init__(self, innerexception, message="Something failed setting up the proxy chain! See innerexception for more details"):
		self.innerexception = innerexception
		self.message = message
		super().__init__(self.message)


# ---------------------------------------------------------------------------
# ADSCAN: ONE-INTERFACE SCOPE FOR THE NAME-RESOLUTION UDP SERVERS (do not remove).
#
# The LLMNR and mDNS servers bind the wildcard address and join their multicast
# group on the requested interface. On Linux that is not a filter: a socket
# bound to the wildcard address receives the datagrams of every group ANY
# socket of the host joined, on every interface (``IP_MULTICAST_ALL`` defaults
# to 1), and every unicast datagram to its port. A host whose own resolver
# joined mDNS on another network therefore fed that network's queries to a
# responder that was asked to serve one interface, and the answers left by
# whatever route the kernel chose.
#
# ``scope_udp_socket_to_interface`` makes the interface a property of the
# socket: only the groups this socket joined are delivered, the socket is bound
# to the device (receive and send), multicast leaves by the interface, and the
# kernel reports the arrival interface of each datagram so the consumer can
# check it again. Each step is best effort and the result says which ones
# held, so a consumer can state what it could not enforce. Locked by
# tests/unit/vendor/test_asysocks_udp_interface_scope.py.
# ---------------------------------------------------------------------------

_IP_MULTICAST_ALL = 49  # linux/in.h
_IP_PKTINFO = 8  # linux/in.h
_IPV6_MULTICAST_ALL = 29  # linux/in6.h
_IPV6_RECVPKTINFO = 49  # linux/in6.h


def scope_udp_socket_to_interface(sock, interface, ips = None):
	"""Restrict ``sock`` to one interface. Returns which restrictions held.

	Works on IPv4 and IPv6 datagram sockets; ``ips`` are the interface's IPv4
	addresses (the first usable one becomes the multicast egress of an IPv4
	socket).
	"""
	import socket
	import sys
	applied = {
		'own_groups_only': False,
		'device_bound': False,
		'arrival_interface': False,
		'multicast_egress': False,
	}
	is_v6 = getattr(sock, 'family', socket.AF_INET) == socket.AF_INET6
	if not is_v6:
		for ip in ips or ():
			try:
				sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
				applied['multicast_egress'] = True
				break
			except (OSError, ValueError):
				continue
	if not sys.platform.startswith('linux'):
		return applied
	try:
		if is_v6:
			sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, 'IPV6_MULTICAST_ALL', _IPV6_MULTICAST_ALL), 0)
		else:
			sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_MULTICAST_ALL', _IP_MULTICAST_ALL), 0)
		applied['own_groups_only'] = True
	except OSError:
		pass
	try:
		sock.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_BINDTODEVICE', 25), str(interface).encode() + b'\0')
		applied['device_bound'] = True
	except OSError:
		pass
	try:
		if is_v6:
			sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, 'IPV6_RECVPKTINFO', _IPV6_RECVPKTINFO), 1)
		else:
			sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_PKTINFO', _IP_PKTINFO), 1)
		applied['arrival_interface'] = True
	except OSError:
		pass
	return applied


def interface_udp_endpoint(sock, in_queue, applied, loop):
	"""ADSCAN: start reading an interface-scoped UDP socket.

	Returns the endpoint that reports each datagram's arrival interface, or
	``None`` when the socket does not report it or the loop has no readers
	(``applied['arrival_interface']`` is then cleared, so the caller states it).
	``in_queue`` only needs ``put_nowait``.
	"""
	if not applied.get('arrival_interface'):
		return None
	endpoint = PktInfoUDPEndpoint(sock, in_queue)
	try:
		endpoint.attach(loop)
	except NotImplementedError:
		applied['arrival_interface'] = False
		return None
	return endpoint


def build_multicast_responder_socket(interface, ips, port, group, group6 = None, socket_factory = None):
	"""ADSCAN: the LLMNR / mDNS socket of one interface. Returns ``(sock, applied)``.

	The socket is restricted to the interface BEFORE it is bound, then bound to
	the wildcard address and joined to the group on each of the interface's
	IPv4 addresses. ``ips`` come from the caller when it knows them (the only
	source on a platform without ``netifaces``).
	"""
	import socket
	import struct
	factory = socket_factory or socket.socket
	sock = factory(socket.AF_INET, socket.SOCK_DGRAM)
	sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
	applied = scope_udp_socket_to_interface(sock, interface, ips)
	sock.bind(('', port))
	for ip in ips or ():
		mreq = socket.inet_aton(group) + socket.inet_aton(ip)
		sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
	if group6:
		try:
			if_index = socket.if_nametoindex(interface)
			mreq6 = socket.inet_pton(socket.AF_INET6, group6) + struct.pack('@I', if_index)
			sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq6)
		except Exception:
			pass
	sock.setblocking(False)
	return sock, applied


def build_nbtns_responder_socket(interface, ips, port = 137, socket_factory = None):
	"""ADSCAN: the NBT-NS socket of one interface. Returns ``(sock, applied)``.

	NBT-NS name queries are subnet broadcasts. On Linux a socket bound to the
	interface's unicast address never receives a broadcast (measured: nothing
	arrives for the subnet broadcast nor for 255.255.255.255), so a responder
	bound that way saw no query at all. Where the socket can be tied to the
	interface (bound to the device, or the kernel reports the arrival interface
	so the consumer can check it) it is bound to the wildcard address, which
	does receive the interface's broadcasts. Anywhere else the unicast bind is
	kept: it is the only bind that cannot hear another interface.
	"""
	import socket
	factory = socket_factory or socket.socket
	sock = factory(socket.AF_INET, socket.SOCK_DGRAM)
	sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
	applied = scope_udp_socket_to_interface(sock, interface)
	if applied['device_bound'] or applied['arrival_interface']:
		sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
		sock.bind(('', port))
		applied['receives_broadcast'] = True
	else:
		for ip in ips or ():
			sock.bind((ip, port))
			break
		applied['receives_broadcast'] = False
	sock.setblocking(False)
	return sock, applied


class UniServer:
	def __init__(self, target:UniTarget, packetizer:Packetizer, bindtype:int = None, handoff:bool = False, interface_ips = None):
		self.target = target
		# ADSCAN: the IPv4 addresses of the interface an interface-named UDP
		# server (LLMNR / mDNS / NBT-NS) serves, given by the caller. Without
		# them the server asks ``netifaces``, which does not exist on Windows:
		# there a responder joined no group and heard nothing.
		self.interface_ips = list(interface_ips) if interface_ips else None
		self.bindtype = bindtype
		# ADSCAN: handoff mode. The server binds nothing; connections accepted by
		# an external owner of the port (ADscan's listener broker) are fed in
		# through ``handle_accepted_stream`` and dispatched exactly as if this
		# server had accepted them (same packetizer, same TLS handshake).
		self.handoff = handoff
		self.packetizer = packetizer
		self.bind_progress_evt = asyncio.Event()
		self.connection_queue = asyncio.Queue()
		self.udpprotocol = None
		self.udptransport = None
		self.udpsocket = None
		# ADSCAN: which one-interface restrictions the UDP socket carries
		# (see scope_udp_socket_to_interface); empty until a server starts.
		self.udp_interface_scope = {}

	async def _interface_udp_endpoint(self, sock, in_queue):
		"""ADSCAN: the endpoint of an interface-scoped UDP server.

		Reads with the arrival interface when the socket reports it; otherwise
		the plain asyncio datagram endpoint, and the scope record says so.
		"""
		loop = asyncio.get_event_loop()
		endpoint = interface_udp_endpoint(sock, in_queue, self.udp_interface_scope, loop)
		if endpoint is not None:
			return endpoint, endpoint
		protofactory = lambda: UDPProtocol(in_queue)
		return await loop.create_datagram_endpoint(protofactory, sock=sock)

	def _interface_ipv4s(self):
		"""ADSCAN: the served interface's IPv4 addresses (caller-given first)."""
		if self.interface_ips:
			return list(self.interface_ips)
		return self.get_ips_from_interface(self.target.hostname, 4)

	def get_interface_from_ip(self):
		try:
			import netifaces
		except:
			logger.warning('netifaces not found! Install it with "pip install netifaces"')
			return []
		
		interfaces = []
		for interface in netifaces.interfaces():
			addresses = netifaces.ifaddresses(interface)
			# Check for IPv4 addresses
			if netifaces.AF_INET in addresses:
				for addr_info in addresses[netifaces.AF_INET]:
					if addr_info['addr'] == self.target.ip or self.target.ip in ['','0.0.0.0', '::', '::0']:
						interfaces.append(interface)
			# Check for IPv6 addresses
			if netifaces.AF_INET6 in addresses:
				for addr_info in addresses[netifaces.AF_INET6]:
					if addr_info['addr'] == self.target.ip or self.target.ip in ['','0.0.0.0', '::', '::0']:
						interfaces.append(interface)
		return interfaces
	
	def get_ips_from_interface(self, interface:str, ip_version:int = 4):
		try:
			import netifaces
		except:
			logger.warning('netifaces not found! Install it with "pip install netifaces"')
			return []
		
		ips = []
		if ip_version == 4:
			addresses = netifaces.ifaddresses(interface)
			if netifaces.AF_INET in addresses:
				for addr_info in addresses[netifaces.AF_INET]:
					ips.append(addr_info['addr'])
		elif ip_version == 6:
			addresses = netifaces.ifaddresses(interface)
			if netifaces.AF_INET6 in addresses:
				for addr_info in addresses[netifaces.AF_INET6]:
					ips.append(addr_info['addr'])
		return ips
	
	async def run_socks5(self, proxy:UniProxyTarget, connection:UniConnection, timeout:int = None):
		"""
		Does the intial "handshake" instructing the remote server to set up the connection to the endpoint
		"""
		stream_task = asyncio.create_task(connection.stream())
		sname = proxy.get_sname()
		tname = proxy.get_tname()
		methods = [SOCKS5Method.NOAUTH]
		if proxy.credential is not None and proxy.credential.username is not None and proxy.credential.password is not None:
			methods.append(SOCKS5Method.PLAIN)
			#methods = [SOCKS5Method.PLAIN]
		try:
			nego = SOCKS5Nego.from_methods(methods)
			logger.debug('[SOCKS5 %s][SETUP] Sending negotiation command to server' % sname)
			await connection.write(nego.to_bytes())

			rep_nego = await asyncio.wait_for(
				SOCKS5NegoReply.from_streamreader(connection.packetizer), 
				timeout = timeout
			)
			logger.debug(
				'[SOCKS5 %s] Got negotiation reply! Server choosen auth type: %s' % (sname, rep_nego.METHOD.name)
			)
			
			if rep_nego.METHOD == SOCKS5Method.PLAIN:
				if proxy.credential is None or proxy.credential.username is None or proxy.credential.password is None:
					raise Exception('SOCKS5 %s] server requires PLAIN authentication, but no credentials were supplied!' % sname)
				
				logger.debug('[SOCKS5 %s]Preforming plaintext auth' % sname)
				await connection.write(
					SOCKS5PlainAuth.construct(
						proxy.credential.username, 
						proxy.credential.password
					).to_bytes()
				)
				rep_data = await asyncio.wait_for(
					connection.packetizer.readexactly(2),
					timeout = timeout
				)

				if rep_data == b'':
					raise SOCKS5AuthFailed() #raise Exception('Plaintext auth failed! Bad username or password')

				rep_nego = SOCKS5PlainAuthReply.from_bytes(rep_data)

				if rep_nego.STATUS != SOCKS5ReplyType.SUCCEEDED:
					raise SOCKS5AuthFailed() #raise Exception('Plaintext auth failed! Bad username or password')

			elif rep_nego.METHOD == SOCKS5Method.GSSAPI:
				raise Exception('[SOCKS5 %s] server requires GSSAPI authentication, but it\'s not supported at the moment' % sname)

			logger.debug('[SOCKS5 %s] Opening channel to %s' % (sname, tname))

			await connection.write(
				SOCKS5Request.from_target(
					proxy
				).to_bytes()
			)
			rep = await asyncio.wait_for(
				SOCKS5Reply.from_streamreader(connection.packetizer), 
				timeout=timeout
			)
			if rep.REP != SOCKS5ReplyType.SUCCEEDED:
				logger.info('[SOCKS5 %s] remote end failed to connect to proxy! Reson: %s' % (sname, rep.REP.name))
				raise SOCKS5ServerErrorReply(rep.REP)
			
			if proxy.protocol.name.startswith('SERVER') is False:
				logger.debug('[SOCKS5 %s] Successfully set up the connection to the endpoint %s ' % (sname,tname))
				return True, None
			
			logger.debug('[SOCKS5 %s] BIND first set completed, port %s available!' % (sname , rep.BIND_PORT))
			#bind in progress, waiting for a second reply to notify us that the remote endpoint connected back.
			
			self.bind_port = rep.BIND_PORT
			self.bind_progress_evt.set() #notifying that the bind port is now available on the socks server to be used
			if proxy.only_bind is True:
				return True, None

			rep = await asyncio.wait_for(
				SOCKS5Reply.from_streamreader(connection.packetizer), 
				timeout=timeout
			)

			if rep.REP != SOCKS5ReplyType.SUCCEEDED:
				logger.info('[SOCKS5 %s] remote end failed to connect to proxy! Reson: %s' % (sname, rep.REP.name))
				raise SOCKS5ServerErrorReply(rep.REP)
			return True, None

		except Exception as e:
			logger.debug('[SOCKS5 %s] Error in run_socks5 %s' % (sname, e))
			return False, e
		finally:
			if stream_task is not None:
				stream_task.cancel()
	
	async def create_link(self):
		remote_writer = None
		remote_reader = None

		try:
			if len(self.target.proxies) > 1:
				logger.debug('Start chaining...')
				
			if len(self.target.proxies) == 1:
				if self.target.proxies[0].protocol == UniProxyProto.SERVER_WSNET:
					from wsnet.pyodide.tcpserver import WSNetworkTCPServer
					if self.target.protocol == UniProto.SERVER_TCP:
						return await WSNetworkTCPServer(self.__handle_connection, self.target.get_ip_or_hostname(), self.target.port, bindtype = 1, reuse_ws = True).run()
					elif self.target.protocol == UniProto.SERVER_SSL_TCP:
						return await WSNetworkTCPServer(self.__handle_connection_ssl, self.target.get_ip_or_hostname(), self.target.port, bindtype = 1, reuse_ws = True).run()
					else:
						raise Exception('WSNET unimplemented proto %s' % self.target.protocol)
				elif self.target.proxies[0].protocol in [UniProxyProto.SERVER_SOCKS5_TCP, UniProxyProto.CLIENT_SSL_SOCKS5_TCP, UniProxyProto.SERVER_SOCKS5_UDP, UniProxyProto.SERVER_SSL_SOCKS5_UDP]:
					#### SOCKS TCP BIND only allows one (1) connection at a time!!!!!! This is a limitation in the RFC
					try:
						ttarget = UniTarget(self.target.proxies[0].server_ip, self.target.proxies[0].server_port, protocol=UniProto.CLIENT_TCP)							
						client = UniClient(ttarget, StreamPacketizer())
						connection = await client.connect()
						_, err = await asyncio.wait_for(self.run_socks5(self.target.proxies[0], connection), timeout=self.target.proxies[-1].timeout)
						if err is not None:
							raise err
						if self.target.protocol == UniProto.SERVER_TCP:
							connection.change_packetizer(copy.deepcopy(self.packetizer))
							await self.connection_queue.put(connection)
							return connection, None
						elif self.target.protocol == UniProto.SERVER_SSL_TCP:
							ssl_ctx = self.target.get_ssl_context(ssl.PROTOCOL_TLS_SERVER)
							packetizer = PacketizerSSL(ssl_ctx, packetizer)
							await packetizer.do_handshake(connection.packetizer, connection, server_side=True)
							connection = UniConnection(connection.packetizer, connection, packetizer)
							await self.connection_queue.put(connection)
							return connection, None

					except asyncio.TimeoutError:
						raise Exception('Proxy Connection establishment timeout')
				else:
					raise Exception("Unsupported proxy protocol %s" % self.target.proxies[0].protocol)
			else:
				raise NotImplementedError()
				client_target = self.target.get_preproxy()
				client = UniClient(client_target, Packetizer())
				connection = await client.connect()

			raise Exception('Should not be here!')		
		except Exception as e:
			logger.exception('[create_link]')
			if remote_writer is not None:
				remote_writer.close()
			raise

	async def handle_accepted_stream(self, reader, writer):
		"""Serve one connection accepted by an external listener (handoff mode)."""
		if self.target.protocol == UniProto.SERVER_SSL_TCP:
			await self.__handle_connection_ssl(reader, writer)
		else:
			await self.__handle_connection(reader, writer)

	async def __handoff_queue(self):
		while True:
			connection = await self.connection_queue.get()
			yield connection

	async def tcp_dispatcher_handoff(self, connection_callback:Callable[[UniConnection], None]):
		while True:
			connection = await self.connection_queue.get()
			asyncio.create_task(connection_callback(connection))

	async def __handle_connection(self, reader, writer):
		packetizer = copy.deepcopy(self.packetizer)
		connection = UniConnection(reader, writer, packetizer)
		await self.connection_queue.put(connection)
		#await connection.closed_evt.wait()

	async def __handle_connection_ssl(self, reader, writer):
		ssl_ctx = None
		try:
			packetizer = copy.deepcopy(self.packetizer)
			ssl_ctx = self.target.get_ssl_context(ssl.PROTOCOL_TLS_SERVER)
			packetizer = PacketizerSSL(ssl_ctx, packetizer)
			await packetizer.do_handshake(reader, writer, server_side=True)
			connection = UniConnection(reader, writer, packetizer)
			await self.connection_queue.put(connection)
			#await connection.closed_evt.wait()
		finally:
			if ssl_ctx is not None:
				del ssl_ctx

	async def start_generic_udp_server(self):
		try:
			in_queue = asyncio.Queue()
			if platform.system() == 'Emscripten':
				from wsnet.pyodide.udpserver import WSNetworkUDPServer
				protofactory = lambda: UDPProtocol(in_queue)
				wsnetserver = WSNetworkUDPServer(protofactory, self.target.get_ip_or_hostname(), self.target.port, bindtype = 1, reuse_ws = True)
				servertransport, serverproto, err = await wsnetserver.run()
				if err is not None:
					raise err
				return servertransport, serverproto, wsnetserver.writer, None
			import socket
			sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
			sock.bind((self.target.get_ip_or_hostname(), self.target.port))
			sock.setblocking(False)
			protofactory = lambda: UDPProtocol(in_queue)
			servertransport, serverproto = await asyncio.get_event_loop().create_datagram_endpoint(protofactory, sock=sock)
			return servertransport, serverproto, sock, None
		except Exception as e:
			return None, None, None, e			  

	async def start_llmnr_server(self):
		try:
			in_queue = asyncio.Queue()
			if platform.system() == 'Emscripten':
				from wsnet.pyodide.udpserver import WSNetworkUDPServer
				protofactory = lambda: UDPProtocol(in_queue)
				wsnetserver = WSNetworkUDPServer(protofactory, self.target.hostname, 5355, bindtype = 2, reuse_ws = False)
				servertransport, serverproto, err = await wsnetserver.run()
				if err is not None:
					raise err
				return servertransport, serverproto, wsnetserver.writer, None
			
			sock, self.udp_interface_scope = build_multicast_responder_socket(
				self.target.hostname, self._interface_ipv4s(), 5355, "224.0.0.252", "FF02:0:0:0:0:0:1:3"
			)
			servertransport, serverproto = await self._interface_udp_endpoint(sock, in_queue)
			return servertransport, serverproto, sock, None
		except Exception as e:
			return None, None, None, e
		
	async def start_mdns_server(self):
		try:
			in_queue = asyncio.Queue()
			if platform.system() == 'Emscripten':
				from wsnet.pyodide.udpserver import WSNetworkUDPServer
				protofactory = lambda: UDPProtocol(in_queue)
				wsnetserver = WSNetworkUDPServer(protofactory, self.target.hostname, 5353, bindtype = 4, reuse_ws = False)
				servertransport, serverproto, err = await wsnetserver.run()
				if err is not None:
					raise err
				return servertransport, serverproto, wsnetserver.writer, None
			
			sock, self.udp_interface_scope = build_multicast_responder_socket(
				self.target.hostname, self._interface_ipv4s(), 5353, "224.0.0.251", "FF02::FB"
			)
			servertransport, serverproto = await self._interface_udp_endpoint(sock, in_queue)
			return servertransport, serverproto, sock, None
		except Exception as e:
			return None, None, None, e
		
	async def start_nbtns_server(self):
		try:
			in_queue = asyncio.Queue()
			if platform.system() == 'Emscripten':
				from wsnet.pyodide.udpserver import WSNetworkUDPServer
				protofactory = lambda: UDPProtocol(in_queue)
				wsnetserver = WSNetworkUDPServer(protofactory, self.target.hostname, 137, bindtype = 3, reuse_ws = False)
				servertransport, serverproto, err = await wsnetserver.run()
				if err is not None:
					raise err
				return servertransport, serverproto, wsnetserver.writer, None
			
			sock, self.udp_interface_scope = build_nbtns_responder_socket(
				self.target.hostname, self._interface_ipv4s(), 137
			)
			servertransport, serverproto = await self._interface_udp_endpoint(sock, in_queue)
			return servertransport, serverproto, sock, None
		except Exception as e:
			return None, None, None, e
		
	async def sendto(self, data, addr):
		if self.udpsocket is None:
			raise Exception('UDP Server not started!')
		if asyncio.iscoroutine(self.udpsocket.sendto) is True:
			await self.udpsocket.sendto(data, addr)
		else:
			self.udpsocket.sendto(data, addr)
	
	async def start_udp_server(self):
		if self.udpsocket is not None:
			return True, None
		
		try:
			if self.bindtype == 1:
				self.udptransport, self.udpprotocol, self.udpsocket, err = await self.start_generic_udp_server()
				if err is not None:
					raise err
					
			elif self.bindtype == 2:
				self.udptransport, self.udpprotocol, self.udpsocket, err = await self.start_llmnr_server()
				if err is not None:
					raise err
					
			elif self.bindtype == 3:
				self.udptransport, self.udpprotocol, self.udpsocket, err = await self.start_nbtns_server()
				if err is not None:
					raise err

			elif self.bindtype == 4:
				self.udptransport, self.udpprotocol, self.udpsocket, err = await self.start_mdns_server()
				if err is not None:
					raise err

			else:
				raise Exception('Unsupported bindtype %s' % self.bindtype)
			
			return True, None
		except Exception as e:
			return None, e

	async def serve(self):
		server = None
		serverobj = None
		try:

			if self.target.protocol == UniProto.SERVER_UDP:
				_, err = await self.start_udp_server()
				if err is not None:
					raise err

				while True:
					socket, data, addr = await self.udpprotocol.in_queue.get()
					yield UniUDPConnection(socket, data, addr)
			
			else:
				if len(self.target.proxies) > 0:
					server, err = await self.create_link()
					if err is not None:
						raise err
					while not server.closed_evt.is_set():
						connection = await self.connection_queue.get()
						yield connection
					
				elif self.handoff is True and self.target.protocol in [UniProto.SERVER_TCP, UniProto.SERVER_SSL_TCP]:
					async for connection in self.__handoff_queue():
						yield connection
				else:
					if self.target.protocol in [UniProto.SERVER_TCP, UniProto.SERVER_SSL_TCP]:
						if self.target.protocol == UniProto.SERVER_TCP:
							server = await asyncio.start_server(self.__handle_connection, self.target.get_ip_or_hostname(), self.target.port)
						elif self.target.protocol == UniProto.SERVER_SSL_TCP:
							server = await asyncio.start_server(self.__handle_connection_ssl, self.target.get_ip_or_hostname(), self.target.port)
						while server.is_serving():
							connection = await self.connection_queue.get()
							yield connection
					else:
						raise Exception('Unknown protocol "%s"' % self.target.protocol)
		finally:
			if server is not None:
				try:
					server.close()
				except:
					pass
			if self.udpprotocol is not None:
				try:
					self.udpprotocol.close()
				except:
					pass
			if self.udpsocket is not None:
				try:
					self.udpsocket.close()
				except:
					pass
			
	
	async def udp_dispatcher(self, connection_callback:Callable[[UniUDPConnection], None]):
		try:
			while True:
				socket, data, addr = await self.udpprotocol.in_queue.get()
				x = asyncio.create_task(connection_callback(UniUDPConnection(socket, data, addr)))
		finally:
			if self.udptransport is not None:
				try:
					self.udptransport.close()
				except Exception as e:
					pass
			if self.udpprotocol is not None:
				try:
					self.udpprotocol.close()
				except Exception as e:
					pass
			if self.udpsocket is not None:
				try:
					self.udpsocket.close()
				except Exception as e:
					pass

	async def tcp_dispatcher(self, server, connection_callback:Callable[[UniConnection], None]):
		try:
			while not server.closed_evt.is_set():
				connection = await self.connection_queue.get()
				x = asyncio.create_task(connection_callback(connection))
		finally:
			if server is not None:
				try:
					server.close()
				except:
					pass

	async def tcp_dispatcher_builtin(self, server, connection_callback:Callable[[UniConnection], None]):
		try:
			while server.is_serving():
				connection = await self.connection_queue.get()
				x = asyncio.create_task(connection_callback(connection))
		finally:
			if server is not None:
				try:
					server.close()
				except:
					pass


	async def serve_callback(self, connection_callback:Callable[[UniConnection], None]):
		server = None
		try:
			if self.target.protocol == UniProto.SERVER_UDP:
				_, err = await self.start_udp_server()
				if err is not None:
					raise err

				dispatcher_task = asyncio.create_task(self.udp_dispatcher(connection_callback))
			
			else:
				if len(self.target.proxies) > 0:
					server, err = await self.create_link()
					if err is not None:
						raise err
					
					dispatcher_task = asyncio.create_task(self.tcp_dispatcher(server, connection_callback))

				elif self.handoff is True and self.target.protocol in [UniProto.SERVER_TCP, UniProto.SERVER_SSL_TCP]:
					dispatcher_task = asyncio.create_task(self.tcp_dispatcher_handoff(connection_callback))
				else:
					if self.target.protocol in [UniProto.SERVER_TCP, UniProto.SERVER_SSL_TCP]:
						if self.target.protocol == UniProto.SERVER_TCP:
							server = await asyncio.start_server(self.__handle_connection, self.target.get_ip_or_hostname(), self.target.port)
						elif self.target.protocol == UniProto.SERVER_SSL_TCP:
							server = await asyncio.start_server(self.__handle_connection_ssl, self.target.get_ip_or_hostname(), self.target.port)
						dispatcher_task = asyncio.create_task(self.tcp_dispatcher_builtin(server, connection_callback))

					else:
						raise Exception('Unknown protocol "%s"' % self.target.protocol)

			return dispatcher_task, None
		except Exception as e:
			return None, e


async def amain():
	import logging

	logger.setLevel(logging.DEBUG)
	proxy = UniProxyTarget()
	proxy.server_ip = '127.0.0.1'
	proxy.server_port = 1080
	proxy.protocol = UniProxyProto.SERVER_SOCKS5_TCP
	target = UniTarget('0.0.0.0', 9999, UniProto.SERVER_TCP, proxies=[proxy])
	packetizer = Packetizer()

	server = UniServer(target, packetizer)
	async for connection in server.serve():
		print('Client connected!')
		async for data in connection.read():
			print(data)




def main():
	asyncio.run(amain())

if __name__ == '__main__':
	main()