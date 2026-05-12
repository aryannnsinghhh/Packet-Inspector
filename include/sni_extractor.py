# ============================================================================
# SNI Extractor - Parses TLS Client Hello to extract Server Name Indication
# ============================================================================
#
# TLS Client Hello Structure (simplified):
#
# Record Layer:
#   - Content Type (1 byte): 0x16 = Handshake
#   - Version (2 bytes): 0x0301 = TLS 1.0, 0x0303 = TLS 1.2
#   - Length (2 bytes)
#
# Handshake Layer:
#   - Handshake Type (1 byte): 0x01 = Client Hello
#   - Length (3 bytes)
#   - Client Version (2 bytes)
#   - Random (32 bytes)
#   - Session ID Length (1 byte)
#   - Session ID (variable)
#   - Cipher Suites Length (2 bytes)
#   - Cipher Suites (variable)
#   - Compression Methods Length (1 byte)
#   - Compression Methods (variable)
#   - Extensions Length (2 bytes)
#   - Extensions (variable)
#
# SNI Extension (type 0x0000):
#   - Extension Type (2 bytes): 0x0000
#   - Extension Length (2 bytes)
#   - SNI List Length (2 bytes)
#   - SNI Type (1 byte): 0x00 = hostname
#   - SNI Length (2 bytes)
#   - SNI Value (variable): The hostname!
#
# ============================================================================
class SNIExtractor:
    CONTENT_TYPE_HANDSHAKE=0x16; HANDSHAKE_CLIENT_HELLO=1; EXTENSION_SNI=0; SNI_TYPE_HOSTNAME=0
    @staticmethod
    def readUint16BE(d): return (d[0]<<8)|d[1]
    @staticmethod
    def readUint24BE(d): return (d[0]<<16)|(d[1]<<8)|d[2]
    @staticmethod
    def isTLSClientHello(payload,length=None):
        if length is None: length=len(payload)
        if length<9 or payload[0]!=SNIExtractor.CONTENT_TYPE_HANDSHAKE: return False
        ver=SNIExtractor.readUint16BE(payload[1:3])
        if ver<0x0300 or ver>0x0304: return False
        rec=SNIExtractor.readUint16BE(payload[3:5])
        if rec>length-5: return False
        return payload[5]==SNIExtractor.HANDSHAKE_CLIENT_HELLO
    @staticmethod
    def extract(payload,length=None):
        if length is None: length=len(payload)
        payload=payload[:length]
        if not SNIExtractor.isTLSClientHello(payload,length): return None
        off=5; _hlen=SNIExtractor.readUint24BE(payload[off+1:off+4]); off+=4; off+=2; off+=32
        if off>=length: return None
        sid=payload[off]; off+=1+sid
        if off+2>length: return None
        clen=SNIExtractor.readUint16BE(payload[off:off+2]); off+=2+clen
        if off>=length: return None
        comp=payload[off]; off+=1+comp
        if off+2>length: return None
        elen=SNIExtractor.readUint16BE(payload[off:off+2]); off+=2; eend=min(off+elen,length)
        while off+4<=eend:
            etype=SNIExtractor.readUint16BE(payload[off:off+2]); edlen=SNIExtractor.readUint16BE(payload[off+2:off+4]); off+=4
            if off+edlen>eend: break
            if etype==SNIExtractor.EXTENSION_SNI:
                if edlen<5: break
                slen=SNIExtractor.readUint16BE(payload[off:off+2])
                if slen<3: break
                stype=payload[off+2]; nlen=SNIExtractor.readUint16BE(payload[off+3:off+5])
                if stype!=SNIExtractor.SNI_TYPE_HOSTNAME or nlen>edlen-5: break
                return payload[off+5:off+5+nlen].decode('latin1')
            off+=edlen
        return None
    @staticmethod
    def extractExtensions(payload,length=None):
        if length is None: length=len(payload)
        payload=payload[:length]
        if not SNIExtractor.isTLSClientHello(payload,length): return []
        off=5; _hlen=SNIExtractor.readUint24BE(payload[off+1:off+4]); off+=4; off+=2; off+=32
        if off>=length: return []
        sid=payload[off]; off+=1+sid
        if off+2>length: return []
        clen=SNIExtractor.readUint16BE(payload[off:off+2]); off+=2+clen
        if off>=length: return []
        comp=payload[off]; off+=1+comp
        if off+2>length: return []
        elen=SNIExtractor.readUint16BE(payload[off:off+2]); off+=2; eend=min(off+elen,length)
        extensions=[]
        while off+4<=eend:
            etype=SNIExtractor.readUint16BE(payload[off:off+2]); edlen=SNIExtractor.readUint16BE(payload[off+2:off+4]); off+=4
            if off+edlen>eend: break
            info=''
            if etype==SNIExtractor.EXTENSION_SNI and edlen>=5:
                slen=SNIExtractor.readUint16BE(payload[off:off+2])
                if slen>=3:
                    stype=payload[off+2]; nlen=SNIExtractor.readUint16BE(payload[off+3:off+5])
                    if stype==SNIExtractor.SNI_TYPE_HOSTNAME and nlen<=edlen-5:
                        info='sni='+payload[off+5:off+5+nlen].decode('latin1')
            if not info:
                sample=payload[off:off+min(edlen,16)].hex()
                info=f'len={edlen} data={sample}'
            extensions.append((etype, info))
            off+=edlen
        return extensions

# ============================================================================
# HTTP Host Header Extractor (for unencrypted HTTP)
# ============================================================================
class HTTPHostExtractor:
    @staticmethod
    def isHTTPRequest(payload,length=None):
        if length is None: length=len(payload)
        return length>=4 and any(payload[:4]==m for m in (b'GET ',b'POST',b'PUT ',b'HEAD',b'DELE',b'PATC',b'OPTI'))
    @staticmethod
    def extract(payload,length=None):
        if length is None: length=len(payload)
        payload=payload[:length]
        if not HTTPHostExtractor.isHTTPRequest(payload,length): return None
        for i in range(max(0,length-5)):
            if payload[i:i+4].lower()==b'host' and payload[i+4]==ord(':'):
                start=i+5
                while start<length and payload[start] in (32,9): start+=1
                end=start
                while end<length and payload[end] not in (13,10): end+=1
                if end>start:
                    host=payload[start:end].decode('latin1'); c=host.find(':')
                    return host[:c] if c!=-1 else host
        return None

# ============================================================================
# DNS Query Extractor (to correlate domain names)
# ============================================================================
class DNSExtractor:
    @staticmethod
    def isDNSQuery(payload,length=None):
        if length is None: length=len(payload)
        if length<12 or (payload[2]&0x80): return False
        return ((payload[4]<<8)|payload[5])!=0
    @staticmethod
    def extractQuery(payload,length=None):
        if length is None: length=len(payload)
        payload=payload[:length]
        if not DNSExtractor.isDNSQuery(payload,length): return None
        off=12; domain=''
        while off<length:
            ll=payload[off]
            if ll==0: break
            if ll>63: break
            off+=1
            if off+ll>length: break
            domain += ('.' if domain else '') + payload[off:off+ll].decode('latin1'); off+=ll
        return domain or None

# ============================================================================
# QUIC SNI Extractor - For QUIC/HTTP3 traffic
# ============================================================================
class QUICSNIExtractor:
    @staticmethod
    def isQUICInitial(payload,length=None):
        if length is None: length=len(payload)
        return length>=5 and (payload[0]&0x80)!=0
    @staticmethod
    def extract(payload,length=None):
        if length is None: length=len(payload)
        if not QUICSNIExtractor.isQUICInitial(payload,length): return None
        for i in range(max(0,length-50)):
            if payload[i]==1 and i>=5:
                r=SNIExtractor.extract(payload[i-5:], length-i+5)
                if r: return r
        return None
