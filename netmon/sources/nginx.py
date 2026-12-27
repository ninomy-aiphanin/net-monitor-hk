"""nginxのアクセスログ(syslogで送られたJSON)の解析。

正常なアクセスは攻撃として扱わず、None を返す。
"""

from __future__ import annotations

import json
import re
from ipaddress import ip_address
from urllib.parse import unquote_plus

from ..events import Severity
from ..net import is_internal
from . import Observation

_SIGNATURES = tuple((kind, re.compile(pattern, re.IGNORECASE)) for kind, pattern in (
    ("SQLインジェクション", r"\bunion\b.{0,40}\bselect\b|information_schema|['\"]\s*(?:or|and)\s+['\"\d].{0,12}=|\b(?:sleep|benchmark|pg_sleep)\s*\("),
    ("Log4Shell攻撃", r"\$\{\s*(?:jndi|\$\{|lower:|upper:|env:)"),
    ("ディレクトリトラバーサル", r"(?:^|[/\\=])\.\.[/\\]|/etc/(?:passwd|shadow)|win\.ini"),
    ("コマンド実行の試み", r"[;|`]\s*(?:wget|curl|bash|sh|nc|cat|id)\b|\$\((?:wget|curl|id|cat)\b|/bin/(?:ba)?sh\b|phpunit.*eval-stdin"),
    ("スクリプト埋め込み (XSS)", r"<\s*script|javascript:|onerror\s*="),
))
_PROBE = re.compile(
    r"/\.(?:env|git|aws|svn|ssh|ht)|/wp-(?:login|admin|config|includes)|xmlrpc\.php|/phpmyadmin|/pma/|"
    r"/cgi-bin/|/actuator|/solr/|/boaform|/HNAP1|/vendor/|/manager/html|\.(?:bak|sql|old)(?:$|\?)",
    re.IGNORECASE,
)


def parse(line: str, server_name: str) -> Observation | None:
    start = line.find("{")
    if start < 0:
        return None
    try:
        entry = json.loads(line[start:])
        ip, uri, status = str(ip_address(entry["addr"])), str(entry["uri"]), int(entry["status"])
        port = int(entry.get("port") or 0) or None
        agent = str(entry.get("ua", ""))
    except (ValueError, KeyError, TypeError):
        return None

    refused = status >= 400

    def make(kind, severity):
        return Observation(kind, severity, ip, "proxy", server_name, port, refused, "proxy-log")

    # %252e のような二重エンコードもあるので、2回まで戻してから調べる。
    decoded = unquote_plus(unquote_plus(uri))
    for kind, pattern in _SIGNATURES:
        if pattern.search(decoded) or pattern.search(agent):
            # 正常応答を返したものは、攻撃が通った可能性があるので重く扱う。
            return make(kind, Severity.MEDIUM if refused else Severity.HIGH)
    if refused and _PROBE.search(decoded):
        return make("弱点を探すアクセス", Severity.MEDIUM)
    if is_internal(ip):
        return None
    if status in (401, 403, 429, 444):
        return make("拒否されたアクセス", Severity.LOW)
    if status in (400, 404, 405):
        return make("不審なリクエスト", Severity.LOW)
    return None
