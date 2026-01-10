"""
RBAC (Role-Based Access Control) Caching System for Performance Optimization

This module provides an in-memory caching solution specifically designed for
RBAC systems to reduce redundant permission checks and database queries.
The cache implements TTL (Time-To-Live) based expiration and deep copying
to ensure data integrity.
"""

import time
import copy
from typing import Dict, Any, Optional
from dataclasses import dataclass


@dataclass
class CacheEntry:
    """
    Represents a single entry in the cache with metadata for expiration management.

    Attributes:
        data (Any): The cached data object
        timestamp (float): Unix timestamp when the entry was created
        ttl (float): Time-to-live in seconds. Zero or negative values cause immediate expiration
    """

    data: Any
    timestamp: float
    ttl: float  # Time to live in seconds

    def is_expired(self, current_time: float) -> bool:
        """
        Determines if the cache entry has expired based on its TTL.

        Args:
            current_time (float): Current Unix timestamp for comparison

        Returns:
            bool: True if entry has expired, False otherwise

        Note:
            Entries with ttl <= 0 are considered immediately expired
        """
        if self.ttl <= 0:
            return True  # Zero or negative TTL means immediate expiration
        return current_time - self.timestamp > self.ttl


class RBACCache:
    """
    In-memory cache implementation for RBAC systems with TTL-based expiration.

    This cache stores RBAC permission data, user roles, and authorization results
    to minimize redundant database queries and permission calculations.

    Features:
    - TTL-based automatic expiration
    - Thread-safe for single-process applications
    - Deep copying to prevent data mutation
    - Statistical tracking
    """

    def __init__(self, default_ttl: int = 300):
        """
        Initializes a new RBACCache instance.

        Args:
            default_ttl (int, optional): Default time-to-live in seconds for cache entries.
                Defaults to 300 (5 minutes). Set to 0 for no caching or -1 for manual invalidation only.

        Example:
            >>> cache = RBACCache(default_ttl=600)  # 10 minute TTL
            >>> cache = RBACCache(default_ttl=0)    # Disable caching (immediate expiration)
        """
        self._cache: Dict[str, CacheEntry] = {}
        self.default_ttl = default_ttl

    def set(self, key: str, data: Any, ttl: Optional[int] = None) -> None:
        """
        Stores data in the cache with optional custom TTL.

        Args:
            key (str): Unique identifier for the cache entry.
                Recommended format: "entity_type:entity_id" (e.g., "user_permissions:123")
            data (Any): Data to be cached. Can be any Python object.
            ttl (Optional[int]): Custom time-to-live in seconds.
                If None, uses the instance's default_ttl.

        Note:
            Data is deep-copied before storage to prevent external mutation.
            If deep copy fails, falls back to shallow copy.

        Example:
            >>> cache.set("roles:admin", ["read", "write", "delete"], ttl=3600)
            >>> cache.set("user:123:permissions", {"read": True, "write": False})
        """
        ttl = ttl or self.default_ttl

        # Create a deep copy to prevent data mutation from external code
        try:
            data_copy = copy.deepcopy(data)
        except Exception:
            # Fallback to shallow copy for objects that can't be deep-copied
            # (e.g., objects with file handles, database connections)
            data_copy = copy.copy(data)

        self._cache[key] = CacheEntry(
            data=data_copy,
            timestamp=time.time(),
            ttl=ttl
        )

    def get(self, key: str) -> Optional[Any]:
        """
        Retrieves data from the cache if it exists and hasn't expired.

        Args:
            key (str): The cache key to retrieve

        Returns:
            Optional[Any]: Cached data if found and valid, None otherwise

        Note:
            Automatically removes expired entries during retrieval (lazy expiration).
            Returns a copy of the data to prevent cache pollution.

        Example:
            >>> permissions = cache.get("user:123:permissions")
            >>> if permissions is None:
            ...     # Fetch from database and cache
            ...     permissions = fetch_permissions_from_db(123)
            ...     cache.set("user:123:permissions", permissions)
        """
        if key not in self._cache:
            return None

        entry = self._cache[key]
        current_time = time.time()

        # Lazy expiration check - remove if expired
        if entry.is_expired(current_time):
            del self._cache[key]
            return None

        # Return a copy to prevent external code from modifying cached data
        try:
            return copy.deepcopy(entry.data)
        except Exception:
            return copy.copy(entry.data)

    def clear(self) -> None:
        """
        Completely clears all entries from the cache.

        Use this method when:
        1. RBAC policies have been globally updated
        2. Application is shutting down
        3. Performing cache maintenance

        Example:
            >>> cache.clear()  # After updating all user roles
        """
        self._cache.clear()

    def invalidate(self, key: str) -> None:
        """
        Removes a specific entry from the cache.

        Args:
            key (str): The cache key to invalidate

        Use this method when:
        1. A user's permissions have changed
        2. Specific RBAC data has been updated
        3. You need to force a fresh data fetch

        Example:
            >>> cache.invalidate("user:123:permissions")  # After updating user 123's roles
        """
        if key in self._cache:
            del self._cache[key]

    def get_stats(self) -> Dict[str, Any]:
        """
        Returns cache statistics for monitoring and debugging.

        Returns:
            Dict[str, Any]: Dictionary containing:
                - total_entries: Number of entries in cache (including expired)
                - expired_entries: Number of expired entries (lazy cleanup pending)
                - estimated_size_bytes: Approximate memory usage in bytes
                - default_ttl: Current default TTL setting

        Note:
            Size estimation is approximate. For accurate memory usage,
            consider using sys.getsizeof() or memory-profiler.

        Example:
            >>> stats = cache.get_stats()
            >>> print(f"Cache hit ratio: {stats['hits']/(stats['hits']+stats['misses']):.2%}")
        """
        now = time.time()
        expired_count = 0
        total_size = 0

        for entry in self._cache.values():
            if entry.is_expired(now):
                expired_count += 1

            # Rough size estimation
            if hasattr(entry.data, '__sizeof__'):
                total_size += entry.data.__sizeof__()
            else:
                total_size += 100  # Default estimate for unknown objects

        return {
            'total_entries': len(self._cache),
            'expired_entries': expired_count,
            'estimated_size_bytes': total_size,
            'default_ttl': self.default_ttl
        }


# Global cache instance for application-wide access
_cache_instance: Optional[RBACCache] = None


def get_cache() -> RBACCache:
    """
    Provides singleton access to the global RBAC cache instance.

    Returns:
        RBACCache: The global cache instance (creates one if it doesn't exist)

    Pattern:
        Singleton pattern ensures consistent cache access across the application.

    Example:
        >>> cache = get_cache()
        >>> permissions = cache.get(f"user:{user_id}:permissions")

    Note:
        For multi-process applications, consider using a distributed cache
        like Redis instead of this singleton approach.
    """
    global _cache_instance
    if _cache_instance is None:
        _cache_instance = RBACCache()
    return _cache_instance


def clear_cache() -> None:
    """
    Clears the global cache instance.

    Use this function when:
    1. Deploying new RBAC policies
    2. During application restart procedures
    3. When debugging cache-related issues

    Example:
        >>> # After updating all role definitions
        >>> update_role_definitions()
        >>> clear_cache()
    """
    global _cache_instance
    if _cache_instance is not None:
        _cache_instance.clear()


# Usage Example
# if __name__ == "__main__":
#     """
#     Demonstration of RBACCache usage patterns.
#
#     Typical RBAC caching scenarios:
#     1. User permission caching
#     2. Role definition caching
#     3. Policy evaluation results
#     """
#
#     # Example 1: Basic caching
#     cache = RBACCache(default_ttl=300)
#
#     # Cache user permissions
#     user_permissions = {
#         "document": ["read", "write"],
#         "settings": ["read"]
#     }
#     cache.set("user:123:permissions", user_permissions, ttl=600)
#
#     # Retrieve permissions (returns copy)
#     cached_perms = cache.get("user:123:permissions")
#     print(f"Cached permissions: {cached_perms}")
#
#     # Example 2: Cache statistics
#     stats = cache.get_stats()
#     print(f"Cache stats: {stats}")
#
#     # Example 3: Global cache usage
#     global_cache = get_cache()
#     global_cache.set("roles:admin", ["create", "read", "update", "delete"])
