"""Bounded, process-local cache for static analysis (never threat decisions)."""

from collections import OrderedDict
from copy import deepcopy
from hashlib import sha256
from threading import Lock
import math
import time


def url_cache_key(url):
    # Preserve the exact normalized URL, including its path, query and fragment.
    return sha256(url.encode("utf-8", errors="surrogatepass")).digest()


class AnalysisCache:
    def __init__(self, max_entries=256, ttl_seconds=60.0, clock=time.monotonic):
        if not isinstance(max_entries, int) or max_entries < 0:
            raise ValueError("Invalid cache capacity")
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("Invalid cache TTL")
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries = OrderedDict()
        self._lock = Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _purge_expired(self, now):
        for key, (expiry, _) in list(self._entries.items()):
            if now >= expiry:
                del self._entries[key]

    def get(self, key):
        with self._lock:
            self._purge_expired(self._clock())
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            self._hits += 1
            self._entries.move_to_end(key)
            return deepcopy(entry[1])

    def put(self, key, value):
        if not self.max_entries:
            return
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            self._entries[key] = (now + self.ttl_seconds, deepcopy(value))
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1

    def stats(self):
        with self._lock:
            self._purge_expired(self._clock())
            return {
                "enabled": self.max_entries > 0,
                "entries": len(self._entries),
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }
