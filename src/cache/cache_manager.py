import asyncio
import hashlib
import json
import logging
import os
import sqlite3
import time
from collections import OrderedDict
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class CacheStrategy(Enum):
    LONG_TERM = "long_term"
    TTL_BASED = "ttl_based"
    SESSION_BOUND = "session_bound"
    NO_CACHE = "no_cache"


class CacheManager:
    def __init__(self, memory_size: int = 10000, disk_path: Optional[str] = None):
        self.memory_size = memory_size
        self.memory_cache: OrderedDict[str, Tuple[Any, float]] = OrderedDict()
        self.strategies: Dict[str, CacheStrategy] = {}
        self._lock = asyncio.Lock()
        db_path = disk_path or str(Path(__file__).parent.parent.parent / "cache" / "cache.db")
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._init_db()

    def _init_db(self) -> None:
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY,
                value TEXT,
                strategy TEXT,
                created_at REAL,
                expires_at REAL,
                access_count INTEGER DEFAULT 0
            )
        """)
        self._db.execute("""
            CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache(expires_at)
        """)
        self._db.commit()

    def set_strategy(self, pattern: str, strategy: CacheStrategy) -> None:
        self.strategies[pattern] = strategy

    def _get_strategy(self, key: str) -> CacheStrategy:
        for pattern, strategy in self.strategies.items():
            if pattern in key:
                return strategy
        return CacheStrategy.TTL_BASED

    async def get(self, key: str) -> Optional[Any]:
        cache_key = self._hash_key(key)
        async with self._lock:
            if cache_key in self.memory_cache:
                value, expires = self.memory_cache[cache_key]
                if expires > time.time():
                    self.memory_cache.move_to_end(cache_key)
                    return value
                del self.memory_cache[cache_key]
        row = self._db.execute(
            "SELECT value, expires_at FROM cache WHERE key = ? AND (expires_at IS NULL OR expires_at > ?)",
            (cache_key, time.time())
        ).fetchone()
        if row:
            self._db.execute("UPDATE cache SET access_count = access_count + 1 WHERE key = ?", (cache_key,))
            self._db.commit()
            value = json.loads(row[0])
            async with self._lock:
                if len(self.memory_cache) >= self.memory_size:
                    self.memory_cache.popitem(last=False)
                self.memory_cache[cache_key] = (value, row[1])
            return value
        return None

    async def set(
        self, key: str, value: Any, ttl: Optional[int] = None, strategy: Optional[CacheStrategy] = None
    ) -> None:
        cache_key = self._hash_key(key)
        strategy = strategy or self._get_strategy(key)
        if strategy == CacheStrategy.NO_CACHE:
            return
        if ttl is None:
            ttl_map = {
                CacheStrategy.LONG_TERM: 86400 * 7,
                CacheStrategy.TTL_BASED: 3600,
                CacheStrategy.SESSION_BOUND: 1800,
                CacheStrategy.NO_CACHE: 0,
            }
            ttl = ttl_map.get(strategy, 3600)
        expires = time.time() + ttl if ttl else 0
        async with self._lock:
            self.memory_cache[cache_key] = (value, expires)
            if len(self.memory_cache) > self.memory_size:
                self.memory_cache.popitem(last=False)
        self._db.execute(
            "INSERT OR REPLACE INTO cache (key, value, strategy, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (cache_key, json.dumps(value), strategy.value, time.time(), expires)
        )
        self._db.commit()

    async def invalidate(self, key: str) -> bool:
        cache_key = self._hash_key(key)
        async with self._lock:
            self.memory_cache.pop(cache_key, None)
        self._db.execute("DELETE FROM cache WHERE key = ?", (cache_key,))
        self._db.commit()
        return True

    async def invalidate_pattern(self, pattern: str) -> int:
        count = 0
        async with self._lock:
            keys_to_delete = [k for k in self.memory_cache if pattern in k]
            for k in keys_to_delete:
                del self.memory_cache[k]
                count += 1
        self._db.execute("DELETE FROM cache WHERE key LIKE ?", (f"%{pattern}%",))
        self._db.commit()
        return count

    async def cleanup_expired(self) -> int:
        now = time.time()
        async with self._lock:
            expired = [k for k, (_, exp) in self.memory_cache.items() if exp < now]
            for k in expired:
                del self.memory_cache[k]
        self._db.execute("DELETE FROM cache WHERE expires_at < ?", (now,))
        self._db.commit()
        return len(expired)

    async def clear(self) -> None:
        async with self._lock:
            self.memory_cache.clear()
        self._db.execute("DELETE FROM cache")
        self._db.commit()

    def get_stats(self) -> Dict[str, Any]:
        mem_count = len(self.memory_cache)
        db_count = self._db.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        total_access = self._db.execute("SELECT SUM(access_count) FROM cache").fetchone()[0] or 0
        return {
            "memory_entries": mem_count,
            "disk_entries": db_count,
            "total_accesses": total_access,
            "memory_size_limit": self.memory_size,
        }

    def _hash_key(self, key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    def close(self) -> None:
        self._db.close()
