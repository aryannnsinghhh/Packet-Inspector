# Platform-specific includes and definitions for cross-platform compatibility
# This header provides portable byte-order conversion functions

# Portable byte order conversion
# Works on any platform without requiring system headers
def swapBytes16(value): return ((value&0xff00)>>8)|((value&0x00ff)<<8)
def swapBytes32(value): return ((value&0xff000000)>>24)|((value&0x00ff0000)>>8)|((value&0x0000ff00)<<8)|((value&0x000000ff)<<24)
def isLittleEndian():
    import sys; return sys.byteorder=='little'
def netToHost16(v): return swapBytes16(v) if isLittleEndian() else v
def netToHost32(v): return swapBytes32(v) if isLittleEndian() else v
def hostToNet16(v): return netToHost16(v)
def hostToNet32(v): return netToHost32(v)
