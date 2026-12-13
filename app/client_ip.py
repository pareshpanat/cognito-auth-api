"""Work out which client IP the rate limiter should count a request against.

Behind a load balancer every connection comes from the balancer, so counting by
the connection's IP would put all users into one bucket. The balancer reports the
real client in ``X-Forwarded-For``, but that header is only partly trustworthy:
each proxy *appends* the address it saw, so everything to the left of the entries
your own proxies added was written by the client and can be forged.

``TRUSTED_PROXY_HOPS`` says how many proxies of yours sit in front of the app
(1 for a single load balancer). The client is then the entry that many places
from the right, the one added by your outermost proxy. With 0 (the default) the
header is ignored, which is the safe choice when the app is reachable directly.
"""
from __future__ import annotations

from collections.abc import Callable


def _header(scope: dict, name: bytes) -> str:
    # Several X-Forwarded-For headers count as one list, in order.
    values = [v.decode("latin1") for k, v in scope.get("headers", []) if k.lower() == name]
    return ",".join(values)


def client_ip(scope: dict, hops: int) -> str:
    client = scope.get("client")
    peer = client[0] if isinstance(client, (tuple, list)) and client else "unknown"
    if hops <= 0:
        return peer
    entries = [part.strip() for part in _header(scope, b"x-forwarded-for").split(",") if part.strip()]
    if len(entries) < hops:
        # Fewer entries than proxies: the header did not come through our proxies.
        return peer
    return entries[-hops]


def make_rate_limit_key(hops: int) -> Callable[[dict], str]:
    """Key for ``RateLimitMiddleware``: one bucket per client IP and path."""

    def key(scope: dict) -> str:
        return f"{client_ip(scope, hops)}:{scope.get('path', '')}"

    return key
