"""IPアドレスの内外判定。"""

from __future__ import annotations

from functools import lru_cache
from ipaddress import ip_address, ip_network

# ipaddress の is_private は文書用アドレスなども含むので、LANで使う範囲だけを列挙する。
_INTERNAL = tuple(ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128",
))


@lru_cache(maxsize=8192)
def is_internal(ip: str) -> bool:
    address = ip_address(ip)
    return any(address in network for network in _INTERNAL)
