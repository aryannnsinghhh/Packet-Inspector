from dataclasses import dataclass
import struct

# Ethernet Header (14 bytes)
# This is the first layer - the "envelope" for the packet

# IPv4 Header (20-60 bytes, usually 20)

# TCP Header (20-60 bytes, usually 20)

# UDP Header (8 bytes - always fixed size)

# Parsed packet information - human-readable format

# TCP Flag constants
class TCPFlags: FIN=1; SYN=2; RST=4; PSH=8; ACK=16; URG=32

# Protocol numbers
class Protocol: ICMP=1; TCP=6; UDP=17

# EtherType values
class EtherType: IPv4=0x0800; IPv6=0x86dd; ARP=0x0806
@dataclass
class ParsedPacket:
    timestamp_sec:int=0; timestamp_usec:int=0; src_mac:str=''; dest_mac:str=''; ether_type:int=0; has_ip:bool=False; ip_version:int=0; src_ip:str=''; dest_ip:str=''; protocol:int=0; ttl:int=0; has_tcp:bool=False; has_udp:bool=False; src_port:int=0; dest_port:int=0; tcp_flags:int=0; seq_number:int=0; ack_number:int=0; payload_length:int=0; payload_data:bytes|None=None
class PacketParser:
    @staticmethod
    def parse(raw, parsed):
        parsed.__dict__.update(ParsedPacket().__dict__); parsed.timestamp_sec=raw.header.ts_sec; parsed.timestamp_usec=raw.header.ts_usec; data=raw.data; off=0
        ok,off=PacketParser.parseEthernet(data,len(data),parsed,off)
        if not ok: return False
        if parsed.ether_type==EtherType.IPv4:
            ok,off=PacketParser.parseIPv4(data,len(data),parsed,off)
            if not ok: return False
            if parsed.protocol==Protocol.TCP:
                ok,off=PacketParser.parseTCP(data,len(data),parsed,off)
                if not ok: return False
            elif parsed.protocol==Protocol.UDP:
                ok,off=PacketParser.parseUDP(data,len(data),parsed,off)
                if not ok: return False
        parsed.payload_length=max(0,len(data)-off); parsed.payload_data=data[off:] if off<len(data) else None; return True
    @staticmethod
    def parseEthernet(data,l,parsed,offset):
        if l<14: return False,offset
        parsed.dest_mac=PacketParser.macToString(data[:6]); parsed.src_mac=PacketParser.macToString(data[6:12]); parsed.ether_type=struct.unpack('>H',data[12:14])[0]; return True,14
    @staticmethod
    def parseIPv4(data,l,parsed,offset):
        if l<offset+20: return False,offset
        ip=data[offset:]; parsed.ip_version=(ip[0]>>4)&15; ihl=ip[0]&15
        if parsed.ip_version!=4: return False,offset
        iphl=ihl*4
        if iphl<20 or l<offset+iphl: return False,offset
        parsed.ttl=ip[8]; parsed.protocol=ip[9]; parsed.src_ip=PacketParser.ipToString(ip[12:16]); parsed.dest_ip=PacketParser.ipToString(ip[16:20]); parsed.has_ip=True; return True,offset+iphl
    @staticmethod
    def parseTCP(data,l,parsed,offset):
        if l<offset+20: return False,offset
        tcp=data[offset:]; parsed.src_port=struct.unpack('>H',tcp[:2])[0]; parsed.dest_port=struct.unpack('>H',tcp[2:4])[0]; parsed.seq_number=struct.unpack('>I',tcp[4:8])[0]; parsed.ack_number=struct.unpack('>I',tcp[8:12])[0]; thl=((tcp[12]>>4)&15)*4; parsed.tcp_flags=tcp[13]
        if thl<20 or l<offset+thl: return False,offset
        parsed.has_tcp=True; return True,offset+thl
    @staticmethod
    def parseUDP(data,l,parsed,offset):
        if l<offset+8: return False,offset
        udp=data[offset:]; parsed.src_port=struct.unpack('>H',udp[:2])[0]; parsed.dest_port=struct.unpack('>H',udp[2:4])[0]; parsed.has_udp=True; return True,offset+8
    @staticmethod
    def macToString(mac): return ':'.join(f'{b:02x}' for b in mac[:6])
    @staticmethod
    def ipToString(ip): return f'{ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}' if not isinstance(ip,int) else f'{ip&255}.{(ip>>8)&255}.{(ip>>16)&255}.{(ip>>24)&255}'
    @staticmethod
    def protocolToString(p): return 'ICMP' if p==1 else 'TCP' if p==6 else 'UDP' if p==17 else f'Unknown({p})'
    @staticmethod
    def tcpFlagsToString(flags):
        r=[]
        for bit,name in [(2,'SYN'),(16,'ACK'),(1,'FIN'),(4,'RST'),(8,'PSH'),(32,'URG')]:
            if flags&bit: r.append(name)
        return ' '.join(r) if r else 'none'
