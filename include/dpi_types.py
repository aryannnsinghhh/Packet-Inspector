from __future__ import annotations
from dataclasses import dataclass, field
from enum import IntEnum
import threading, time
from typing import Optional

# ============================================================================
# Five-Tuple: Uniquely identifies a connection/flow
# ============================================================================
class FiveTuple:
    def __init__(self, src_ip=0, dst_ip=0, src_port=0, dst_port=0, protocol=0):
        self.src_ip=src_ip&0xffffffff; self.dst_ip=dst_ip&0xffffffff; self.src_port=src_port&0xffff; self.dst_port=dst_port&0xffff; self.protocol=protocol&0xff
    def __eq__(self,o): return isinstance(o, FiveTuple) and (self.src_ip,self.dst_ip,self.src_port,self.dst_port,self.protocol)==(o.src_ip,o.dst_ip,o.src_port,o.dst_port,o.protocol)
    def __hash__(self): return FiveTupleHash()(self)
    def reverse(self): return FiveTuple(self.dst_ip,self.src_ip,self.dst_port,self.src_port,self.protocol)
    @staticmethod
    def _ip(ip): return f"{ip&255}.{(ip>>8)&255}.{(ip>>16)&255}.{(ip>>24)&255}"
    def toString(self):
        p='TCP' if self.protocol==6 else 'UDP' if self.protocol==17 else '?'
        return f"{self._ip(self.src_ip)}:{self.src_port} -> {self._ip(self.dst_ip)}:{self.dst_port} ({p})"
    def __repr__(self): return self.toString()

class FiveTupleHash:
    def __call__(self,t):
        h=0
        for v in (t.src_ip,t.dst_ip,t.src_port,t.dst_port,t.protocol):
            h ^= (hash(v)+0x9e3779b9+((h<<6)&((1<<64)-1))+(h>>2)); h &= (1<<64)-1
        return h

# ============================================================================
# Application Classification
# ============================================================================
class AppType(IntEnum):
    UNKNOWN=0; HTTP=1; HTTPS=2; DNS=3; TLS=4; QUIC=5; GOOGLE=6; FACEBOOK=7; YOUTUBE=8; TWITTER=9; INSTAGRAM=10; NETFLIX=11; AMAZON=12; MICROSOFT=13; APPLE=14; WHATSAPP=15; TELEGRAM=16; TIKTOK=17; SPOTIFY=18; ZOOM=19; DISCORD=20; GITHUB=21; CLOUDFLARE=22; APP_COUNT=23

def appTypeToString(type_):
    try: type_=AppType(type_)
    except ValueError: return 'Unknown'
    return {AppType.UNKNOWN:'Unknown',AppType.HTTP:'HTTP',AppType.HTTPS:'HTTPS',AppType.DNS:'DNS',AppType.TLS:'TLS',AppType.QUIC:'QUIC',AppType.GOOGLE:'Google',AppType.FACEBOOK:'Facebook',AppType.YOUTUBE:'YouTube',AppType.TWITTER:'Twitter/X',AppType.INSTAGRAM:'Instagram',AppType.NETFLIX:'Netflix',AppType.AMAZON:'Amazon',AppType.MICROSOFT:'Microsoft',AppType.APPLE:'Apple',AppType.WHATSAPP:'WhatsApp',AppType.TELEGRAM:'Telegram',AppType.TIKTOK:'TikTok',AppType.SPOTIFY:'Spotify',AppType.ZOOM:'Zoom',AppType.DISCORD:'Discord',AppType.GITHUB:'GitHub',AppType.CLOUDFLARE:'Cloudflare'}.get(type_,'Unknown')

def sniToAppType(sni):
    if not sni: return AppType.UNKNOWN
    s=sni.lower()
    checks=[(('google','gstatic','googleapis','ggpht','gvt1'),AppType.GOOGLE),(('youtube','ytimg','youtu.be','yt3.ggpht'),AppType.YOUTUBE),(('facebook','fbcdn','fb.com','fbsbx','meta.com'),AppType.FACEBOOK),(('instagram','cdninstagram'),AppType.INSTAGRAM),(('whatsapp','wa.me'),AppType.WHATSAPP),(('twitter','twimg','x.com','t.co'),AppType.TWITTER),(('netflix','nflxvideo','nflximg'),AppType.NETFLIX),(('amazon','amazonaws','cloudfront','aws'),AppType.AMAZON),(('microsoft','msn.com','office','azure','live.com','outlook','bing'),AppType.MICROSOFT),(('apple','icloud','mzstatic','itunes'),AppType.APPLE),(('telegram','t.me'),AppType.TELEGRAM),(('tiktok','tiktokcdn','musical.ly','bytedance'),AppType.TIKTOK),(('spotify','scdn.co'),AppType.SPOTIFY),(('zoom',),AppType.ZOOM),(('discord','discordapp'),AppType.DISCORD),(('github','githubusercontent'),AppType.GITHUB),(('cloudflare','cf-'),AppType.CLOUDFLARE)]
    for pats,app in checks:
        if any(p in s for p in pats): return app
    return AppType.HTTPS

# ============================================================================
# Connection State
# ============================================================================
class ConnectionState(IntEnum): NEW=0; ESTABLISHED=1; CLASSIFIED=2; BLOCKED=3; CLOSED=4

# ============================================================================
# Packet Action (what to do with the packet)
# ============================================================================
class PacketAction(IntEnum): FORWARD=0; DROP=1; INSPECT=2; LOG_ONLY=3

# ============================================================================
# Connection Entry (tracked per flow)
# ============================================================================
@dataclass
class Connection:
    tuple: FiveTuple=field(default_factory=FiveTuple); state: ConnectionState=ConnectionState.NEW; app_type: AppType=AppType.UNKNOWN; sni: str=''; packets_in:int=0; packets_out:int=0; bytes_in:int=0; bytes_out:int=0; first_seen:float=field(default_factory=time.monotonic); last_seen:float=field(default_factory=time.monotonic); action:PacketAction=PacketAction.FORWARD; syn_seen:bool=False; syn_ack_seen:bool=False; fin_seen:bool=False
# ============================================================================
# Packet wrapper for queue passing
# ============================================================================
@dataclass
class PacketJob:
    packet_id:int=0; tuple:FiveTuple=field(default_factory=FiveTuple); data:bytes=b''; eth_offset:int=0; ip_offset:int=0; transport_offset:int=0; payload_offset:int=0; payload_length:int=0; tcp_flags:int=0; payload_data:Optional[bytes]=None; ts_sec:int=0; ts_usec:int=0

# ============================================================================
# Statistics - uses regular uint64_t, protected by mutex externally
# ============================================================================
class AtomicCounter:
    def __init__(self,value=0): self.value=value; self._lock=threading.Lock()
    def increment(self,amount=1):
        with self._lock: self.value+=amount; return self.value
    def load(self):
        with self._lock: return self.value
@dataclass
class DPIStats:
    total_packets:AtomicCounter=field(default_factory=AtomicCounter); total_bytes:AtomicCounter=field(default_factory=AtomicCounter); forwarded_packets:AtomicCounter=field(default_factory=AtomicCounter); dropped_packets:AtomicCounter=field(default_factory=AtomicCounter); tcp_packets:AtomicCounter=field(default_factory=AtomicCounter); udp_packets:AtomicCounter=field(default_factory=AtomicCounter); other_packets:AtomicCounter=field(default_factory=AtomicCounter); active_connections:AtomicCounter=field(default_factory=AtomicCounter)
