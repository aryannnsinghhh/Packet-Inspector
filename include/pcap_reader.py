from dataclasses import dataclass, field
import struct, sys

# PCAP Global Header (24 bytes)
# This is at the very beginning of every .pcap file
PCAP_MAGIC_NATIVE=0xa1b2c3d4; PCAP_MAGIC_SWAPPED=0xd4c3b2a1
@dataclass
class PcapGlobalHeader:
    magic_number:int=0; version_major:int=0; version_minor:int=0; thiszone:int=0; sigfigs:int=0; snaplen:int=0; network:int=0; raw:bytes=b''
# PCAP Packet Header (16 bytes)
# Each packet in the file starts with this header
@dataclass
class PcapPacketHeader:
    ts_sec:int=0; ts_usec:int=0; incl_len:int=0; orig_len:int=0
# Represents a single captured packet
@dataclass
class RawPacket:
    header:PcapPacketHeader=field(default_factory=PcapPacketHeader); data:bytes=b''
# Class to read PCAP files
class PcapReader:
    def __init__(self): self.file_=None; self.global_header_=PcapGlobalHeader(); self.needs_byte_swap_=False; self._endian='<'
    def __del__(self): self.close()
    def open(self, filename):
        self.close()
        try: self.file_=open(filename,'rb')
        except OSError:
            print(f'Error: Could not open file: {filename}', file=sys.stderr); return False
        raw=self.file_.read(24)
        if len(raw)!=24:
            print('Error: Could not read PCAP global header', file=sys.stderr); self.close(); return False
        magic_le=struct.unpack('<I', raw[:4])[0]
        if magic_le==PCAP_MAGIC_NATIVE: self.needs_byte_swap_=False; self._endian='<'
        elif magic_le==PCAP_MAGIC_SWAPPED: self.needs_byte_swap_=True; self._endian='>'
        else:
            print(f'Error: Invalid PCAP magic number: 0x{magic_le:x}', file=sys.stderr); self.close(); return False
        vals=struct.unpack(self._endian+'IHHIIII', raw)
        self.global_header_=PcapGlobalHeader(*vals, raw=raw)
        print(f'Opened PCAP file: {filename}')
        print(f'  Version: {self.global_header_.version_major}.{self.global_header_.version_minor}')
        print(f'  Snaplen: {self.global_header_.snaplen} bytes')
        print(f"  Link type: {self.global_header_.network}{' (Ethernet)' if self.global_header_.network==1 else ''}")
        return True
    def close(self):
        if self.file_ and not self.file_.closed: self.file_.close()
        self.file_=None; self.needs_byte_swap_=False
    def readNextPacket(self, packet):
        if not self.file_ or self.file_.closed: return False
        rawh=self.file_.read(16)
        if len(rawh)!=16: return False
        packet.header=PcapPacketHeader(*struct.unpack(self._endian+'IIII', rawh))
        if packet.header.incl_len>self.global_header_.snaplen or packet.header.incl_len>65535:
            print(f'Error: Invalid packet length: {packet.header.incl_len}', file=sys.stderr); return False
        data=self.file_.read(packet.header.incl_len)
        if len(data)!=packet.header.incl_len:
            print('Error: Could not read packet data', file=sys.stderr); return False
        packet.data=data; return True
    def getGlobalHeader(self): return self.global_header_
    def isOpen(self): return self.file_ is not None and not self.file_.closed
    def needsByteSwap(self): return self.needs_byte_swap_
    def maybeSwap16(self,v): return v if not self.needs_byte_swap_ else ((v&0xff00)>>8)|((v&0x00ff)<<8)
    def maybeSwap32(self,v): return v if not self.needs_byte_swap_ else ((v&0xff000000)>>24)|((v&0x00ff0000)>>8)|((v&0x0000ff00)<<8)|((v&0x000000ff)<<24)
