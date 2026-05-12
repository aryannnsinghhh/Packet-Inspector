from dataclasses import dataclass
from enum import IntEnum
import threading
from dpi_types import AppType, appTypeToString

# ============================================================================
# Rule Manager - Manages blocking/filtering rules
# ============================================================================
#
# Rules can be:
# 1. IP-based: Block specific source IPs
# 2. App-based: Block specific applications (detected via SNI)
# 3. Domain-based: Block specific domains
# 4. Port-based: Block specific destination ports
#
# Rules are thread-safe for concurrent access from FP threads
# ============================================================================
class BlockReasonType(IntEnum): IP=0; APP=1; DOMAIN=2; PORT=3
@dataclass
class BlockReason: type:BlockReasonType; detail:str
@dataclass
class RuleStats: blocked_ips:int=0; blocked_apps:int=0; blocked_domains:int=0; blocked_ports:int=0
class RuleManager:
    BlockReason=BlockReason
    def __init__(self):
        self.ip_mutex_=threading.RLock(); self.blocked_ips_=set(); self.app_mutex_=threading.RLock(); self.blocked_apps_=set(); self.domain_mutex_=threading.RLock(); self.blocked_domains_=set(); self.domain_patterns_=[]; self.port_mutex_=threading.RLock(); self.blocked_ports_=set()
    # ========== IP Blocking ==========
    @staticmethod
    def parseIP(ip):
        r=0; octet=0; shift=0
        for c in ip:
            if c=='.': r|=octet<<shift; shift+=8; octet=0
            elif '0'<=c<='9': octet=octet*10+ord(c)-48
        return (r|(octet<<shift))&0xffffffff
    @staticmethod
    def ipToString(ip): return f'{ip&255}.{(ip>>8)&255}.{(ip>>16)&255}.{(ip>>24)&255}'
    def blockIP(self,ip):
        if isinstance(ip,str): ip=self.parseIP(ip)
        with self.ip_mutex_: self.blocked_ips_.add(ip)
        print(f'[RuleManager] Blocked IP: {self.ipToString(ip)}')
    def unblockIP(self,ip):
        if isinstance(ip,str): ip=self.parseIP(ip)
        with self.ip_mutex_: self.blocked_ips_.discard(ip)
        print(f'[RuleManager] Unblocked IP: {self.ipToString(ip)}')
    def isIPBlocked(self,ip):
        with self.ip_mutex_: return ip in self.blocked_ips_
    def getBlockedIPs(self):
        with self.ip_mutex_: return [self.ipToString(i) for i in self.blocked_ips_]
    # ========== Application Blocking ==========
    def blockApp(self,app):
        app=AppType(app)
        with self.app_mutex_: self.blocked_apps_.add(app)
        print(f'[RuleManager] Blocked app: {appTypeToString(app)}')
    def unblockApp(self,app):
        app=AppType(app)
        with self.app_mutex_: self.blocked_apps_.discard(app)
        print(f'[RuleManager] Unblocked app: {appTypeToString(app)}')
    def isAppBlocked(self,app):
        with self.app_mutex_: return AppType(app) in self.blocked_apps_
    def getBlockedApps(self):
        with self.app_mutex_: return list(self.blocked_apps_)
    # ========== Domain Blocking ==========
    def blockDomain(self,domain):
        with self.domain_mutex_:
            self.domain_patterns_.append(domain) if '*' in domain else self.blocked_domains_.add(domain)
        print(f'[RuleManager] Blocked domain: {domain}')
    def unblockDomain(self,domain):
        with self.domain_mutex_:
            if '*' in domain:
                if domain in self.domain_patterns_: self.domain_patterns_.remove(domain)
            else: self.blocked_domains_.discard(domain)
        print(f'[RuleManager] Unblocked domain: {domain}')
    @staticmethod
    def domainMatchesPattern(domain,pattern):
        if len(pattern)>=2 and pattern[0]=='*' and pattern[1]=='.':
            suffix=pattern[1:]
            return (len(domain)>=len(suffix) and domain.endswith(suffix)) or domain==pattern[2:]
        return False
    def isDomainBlocked(self,domain):
        with self.domain_mutex_:
            if domain in self.blocked_domains_: return True
            ld=domain.lower()
            return any(self.domainMatchesPattern(ld,p.lower()) for p in self.domain_patterns_)
    def getBlockedDomains(self):
        with self.domain_mutex_: return list(self.blocked_domains_)+list(self.domain_patterns_)
    # ========== Port Blocking ==========
    def blockPort(self,port):
        with self.port_mutex_: self.blocked_ports_.add(port&0xffff)
        print(f'[RuleManager] Blocked port: {port}')
    def unblockPort(self,port):
        with self.port_mutex_: self.blocked_ports_.discard(port&0xffff)
    def isPortBlocked(self,port):
        with self.port_mutex_: return (port&0xffff) in self.blocked_ports_
    # ========== Combined Check ==========
    def shouldBlock(self,src_ip,dst_port,app,domain):
        if self.isIPBlocked(src_ip): return BlockReason(BlockReasonType.IP,self.ipToString(src_ip))
        if self.isPortBlocked(dst_port): return BlockReason(BlockReasonType.PORT,str(dst_port))
        if self.isAppBlocked(app): return BlockReason(BlockReasonType.APP,appTypeToString(app))
        if domain and self.isDomainBlocked(domain): return BlockReason(BlockReasonType.DOMAIN,domain)
        return None
    # ========== Rule Persistence ==========
    def saveRules(self,filename):
        try:
            with open(filename,'w',encoding='utf-8') as f:
                f.write('[BLOCKED_IPS]\n'); [f.write(x+'\n') for x in self.getBlockedIPs()]
                f.write('\n[BLOCKED_APPS]\n'); [f.write(appTypeToString(x)+'\n') for x in self.getBlockedApps()]
                f.write('\n[BLOCKED_DOMAINS]\n'); [f.write(x+'\n') for x in self.getBlockedDomains()]
                f.write('\n[BLOCKED_PORTS]\n'); [f.write(str(x)+'\n') for x in self.blocked_ports_]
        except OSError: return False
        print(f'[RuleManager] Rules saved to: {filename}'); return True
    def loadRules(self,filename):
        try: lines=open(filename,encoding='utf-8').read().splitlines()
        except OSError: return False
        sec=''
        for line in lines:
            if not line: continue
            if line[0]=='[': sec=line; continue
            if sec=='[BLOCKED_IPS]': self.blockIP(line)
            elif sec=='[BLOCKED_APPS]':
                for i in range(int(AppType.APP_COUNT)):
                    if appTypeToString(AppType(i))==line: self.blockApp(AppType(i)); break
            elif sec=='[BLOCKED_DOMAINS]': self.blockDomain(line)
            elif sec=='[BLOCKED_PORTS]': self.blockPort(int(line))
        print(f'[RuleManager] Rules loaded from: {filename}'); return True
    def clearAll(self):
        self.blocked_ips_.clear(); self.blocked_apps_.clear(); self.blocked_domains_.clear(); self.domain_patterns_.clear(); self.blocked_ports_.clear(); print('[RuleManager] All rules cleared')
    # ========== Statistics ==========
    def getStats(self): return RuleStats(len(self.blocked_ips_),len(self.blocked_apps_),len(self.blocked_domains_)+len(self.domain_patterns_),len(self.blocked_ports_))
