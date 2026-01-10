"""
Permission Resolution System for RBAC

This module provides a comprehensive permission resolution system for RBAC (Role-Based Access Control).
It handles permission inheritance, wildcard expansion, normalization, and caching to efficiently
determine what permissions a role has, including inherited permissions from parent roles.

Key Features:
- Hierarchical permission inheritance resolution
- Wildcard permission expansion (e.g., "users.*" -> "users.create", "users.read", etc.)
- Multi-level caching for performance optimization
- Permission normalization and deduplication
- Singleton pattern for global access
"""

from typing import List, Set, Dict, Any
from .utils import expand_wildcard_permissions, normalize_permission
from .role_loader import get_role_loader
from .config_loader import get_config_loader
from .exceptions import RoleNotFoundError


class PermissionResolver:
    """
    Core permission resolution engine for RBAC system.

    This class is responsible for determining the complete set of permissions
    associated with a role, including:
    1. Direct permissions assigned to the role
    2. Inherited permissions from parent roles
    3. Wildcard-expanded permissions

    The resolver implements caching at multiple levels to optimize performance
    for repeated permission checks.

    Attributes:
        role_loader (RoleLoader): Instance for loading role definitions
        config_loader (ConfigLoader): Instance for accessing configuration
        _permissions_cache (Dict[str, List[str]]): Cache for role permission sets
        _check_permission_cache (Dict[str, bool]): Cache for individual permission checks

    Design Patterns:
        - Facade pattern: Simplifies complex permission resolution logic
        - Singleton pattern: Global access via get_permission_resolver()
        - Caching pattern: Multi-level caching for performance
    """

    def __init__(self):
        """
        Initializes the PermissionResolver with required dependencies.

        Dependencies:
            - RoleLoader: For loading role definitions and inheritance chains
            - ConfigLoader: For accessing system configuration and permission lists

        Cache Initialization:
            - _permissions_cache: Stores complete permission lists for roles
            - _check_permission_cache: Stores boolean results for specific role-permission checks

        Performance Considerations:
            - Cache sizes grow with unique role-permission combinations
            - Consider implementing cache limits or TTLs for large systems
            - Thread safety: Caches are not thread-safe by default

        Example:
            >>> resolver = PermissionResolver()
            >>> # Internal dependencies are automatically loaded
            >>> print(type(resolver.role_loader))  # <class 'RoleLoader'>
        """
        self.role_loader = get_role_loader()
        self.config_loader = get_config_loader()

        # Two-level caching strategy:
        # 1. Cache for complete permission sets per role
        self._permissions_cache: Dict[str, List[str]] = {}

        # 2. Cache for individual permission checks (role:permission -> bool)
        self._check_permission_cache: Dict[str, bool] = {}

    def get_role_permissions(self, role_code: str) -> List[str]:
        """
        Retrieves all permissions for a role, including inherited permissions.

        This is the primary method for determining what a role can do. It:
        1. Checks cache for existing results
        2. Loads role data and inheritance chain
        3. Collects permissions from all ancestors
        4. Expands wildcard permissions
        5. Normalizes and sorts the result
        6. Caches the result for future use

        Args:
            role_code (str): Unique identifier of the role. Case-sensitive.
                           Format should match role definition codes.

        Returns:
            List[str]: Sorted list of normalized permission strings.
                     Format: "resource.action" (e.g., "users.create", "documents.read")

        Raises:
            RoleNotFoundError: If the specified role code doesn't exist in the system

        Complexity:
            O(n + m + p) where:
            - n: Depth of inheritance hierarchy
            - m: Number of direct permissions
            - p: Number of possible permissions for wildcard expansion

        Example:
            >>> permissions = resolver.get_role_permissions('admin')
            >>> print(permissions[:3])  # First 3 permissions
            ['documents.create', 'documents.delete', 'documents.read']

        Caching Behavior:
            First call: Full resolution and caching
            Subsequent calls: O(1) cache lookup

        Notes:
            - Results are sorted alphabetically for consistency
            - Wildcards are expanded against all system permissions
            - Permissions are normalized (trimmed, lowercased, etc.)
        """
        # Check cache first - O(1) for cached roles
        if role_code in self._permissions_cache:
            return self._permissions_cache[role_code]

        # Load role definition data
        role_data = self.role_loader.get_role_data(role_code)

        # Get complete inheritance chain (all ancestor roles)
        inherited_roles = self.role_loader.get_inherited_roles(role_code)

        # Collect permissions from current role and all ancestors
        all_permissions = self._collect_all_permissions(role_data, inherited_roles)

        # Get all possible permissions from system configuration
        all_possible_permissions = self.config_loader.get_all_permissions()

        # Expand wildcard permissions (e.g., "users.*" -> ["users.create", "users.read", ...])
        expanded_permissions = expand_wildcard_permissions(
            all_permissions,
            all_possible_permissions
        )

        # Normalize each permission (standardize format) and sort
        normalized_permissions = sorted([
            normalize_permission(perm) for perm in expanded_permissions
        ])

        # Cache the result for future requests
        self._permissions_cache[role_code] = normalized_permissions

        return normalized_permissions

    def _collect_all_permissions(self,
                                role_data: dict,
                                inherited_roles: List[str]) -> Set[str]:
        """
        Recursively collects all permissions from a role and its ancestors.

        This internal method implements the permission aggregation logic,
        traversing the inheritance hierarchy to build a complete permission set.

        Args:
            role_data (dict): The role definition data for the current role.
                            Expected structure: {'code': str, 'permissions': List[str], ...}
            inherited_roles (List[str]): List of role codes that this role inherits from.
                                       Can be empty for roles with no parents.

        Returns:
            Set[str]: Unique set of all permissions (including wildcards) from
                     the current role and all inherited roles.

        Algorithm:
            1. Add direct permissions from current role
            2. For each parent role:
                a. Load parent role data
                b. Recursively collect permissions (handles multi-level inheritance)
                c. Add to cumulative set

        Example:
            >>> role_data = {'permissions': ['users.read', 'documents.*']}
            >>> inherited_roles = ['editor', 'viewer']
            >>> permissions = resolver._collect_all_permissions(role_data, inherited_roles)
            >>> print(sorted(permissions))
            ['documents.*', 'users.read', ...]  # Plus permissions from editor and viewer

        Error Handling:
            - Silently skips non-existent inherited roles (should be caught during validation)
            - Continues processing even if some parent roles fail to load

        Performance:
            - Uses sets for O(1) permission addition and deduplication
            - Avoids duplicate processing of the same role in deep hierarchies
        """
        permissions = set()

        # Add direct permissions from the current role
        role_permissions = role_data.get('permissions', [])
        permissions.update(role_permissions)

        # Recursively add permissions from all inherited roles
        for parent_role_code in inherited_roles:
            try:
                parent_data = self.role_loader.get_role_data(parent_role_code)
                parent_permissions = parent_data.get('permissions', [])
                permissions.update(parent_permissions)
            except RoleNotFoundError:
                # Skip non-existent roles (should be caught during system validation)
                # Logging this scenario might be appropriate for monitoring
                continue

        return permissions

    def check_permission(self, role_code: str, permission: str) -> bool:
        """
        Checks if a specific permission is granted to a role.

        This is the authorization check method used throughout the system
        to verify if a role has a particular permission.

        Args:
            role_code (str): The role to check permissions for
            permission (str): The permission to verify.
                            Format: "resource.action" (e.g., "users.create")

        Returns:
            bool: True if the role has the permission (directly, inherited, or via wildcard),
                  False otherwise.

        Raises:
            RoleNotFoundError: If the specified role doesn't exist

        Algorithm:
            1. Check cache for this specific role-permission combination
            2. Get complete permission list for the role (cached)
            3. Check if normalized permission exists in the list

        Example:
            >>> # Check if admin role can delete users
            >>> can_delete = resolver.check_permission('admin', 'users.delete')
            >>> if can_delete:
            ...     perform_user_deletion()
            ... else:
            ...     raise PermissionDeniedError("Insufficient permissions")

        Performance Optimization:
            - Two-level caching: permission lists and specific checks
            - Normalization ensures consistent comparison
            - O(1) for cached checks after first resolution

        Security Considerations:
            - Always normalize permissions before comparison
            - Wildcards are expanded during permission resolution, not here
            - Results are cached; consider cache invalidation on permission changes

        Use Cases:
            - API endpoint authorization
            - UI element visibility control
            - Business logic permission gates
        """
        # Create cache key for this specific check
        cache_key = f"{role_code}:{permission}"

        # Return cached result if available
        if cache_key in self._check_permission_cache:
            return self._check_permission_cache[cache_key]

        # Get all permissions for the role (uses its own cache)
        role_permissions = self.get_role_permissions(role_code)

        # Normalize the requested permission for consistent comparison
        normalized_permission = normalize_permission(permission)

        # Check if permission exists in role's permission set
        has_permission = normalized_permission in role_permissions

        # Cache the result for future identical checks
        self._check_permission_cache[cache_key] = has_permission

        return has_permission

    def clear_cache(self, role_code: str = None) -> None:
        """
        Clears permission caches, optionally for a specific role.

        Use this method when:
        1. Role definitions have been modified
        2. Role inheritance has changed
        3. System permissions have been updated
        4. Debugging caching issues

        Args:
            role_code (str, optional): Specific role to clear from cache.
                                      If None, clears entire cache.

        Example:
            >>> # After updating admin role permissions
            >>> update_role_permissions('admin', new_permissions)
            >>> resolver.clear_cache('admin')  # Clear only admin's cache

            >>> # After major system update
            >>> deploy_new_permissions()
            >>> resolver.clear_cache()  # Clear all caches
        """
        if role_code:
            # Clear specific role from permissions cache
            self._permissions_cache.pop(role_code, None)

            # Clear all permission checks for this role
            keys_to_remove = [k for k in self._check_permission_cache.keys()
                            if k.startswith(f"{role_code}:")]
            for key in keys_to_remove:
                self._check_permission_cache.pop(key, None)
        else:
            # Clear all caches
            self._permissions_cache.clear()
            self._check_permission_cache.clear()


# Global singleton instance for application-wide access
_permission_resolver = None


def get_permission_resolver() -> PermissionResolver:
    """
    Returns the global singleton instance of PermissionResolver.

    Returns:
        PermissionResolver: The global permission resolver instance

    Pattern:
        Singleton pattern ensures consistent permission resolution
        across the entire application with shared caching.

    Thread Safety:
        Initial creation is not thread-safe. Recommended to call
        during application startup before multi-threaded access.

    Example:
        >>> # Application initialization (single-threaded)
        >>> from rbac.permission_resolver import get_permission_resolver
        >>>
        >>> # In request handlers or service classes
        >>> resolver = get_permission_resolver()
        >>>
        >>> # Check permissions
        >>> if resolver.check_permission(user_role, 'documents.edit'):
        ...     allow_editing()

    Best Practices:
        1. Initialize during application startup
        2. Use the same instance throughout the application
        3. Clear cache when permissions change (via webhook or admin action)
        4. Monitor cache hit rates for performance tuning
    """
    global _permission_resolver
    if _permission_resolver is None:
        _permission_resolver = PermissionResolver()
    return _permission_resolver


# Usage examples and demonstration
# if __name__ == "__main__":
#     """
#     Demonstration of PermissionResolver functionality.
#
#     This section shows common usage patterns and best practices.
#     """

#     # Get global instance
#     resolver = get_permission_resolver()
#
#     # Example 1: Get all permissions for a role
#     try:
#         admin_permissions = resolver.get_role_permissions('admin')
#         print(f"   Found {len(admin_permissions)} permissions")
#         if admin_permissions:
#             print(f"   Sample: {admin_permissions[:3]}...")
#     except RoleNotFoundError as e:
#         print(f"   Error: {e}")
#
#     # Example 2: Check specific permission
#
#     test_cases = [
#         ('admin', 'users.create'),
#         ('editor', 'documents.edit'),
#         ('viewer', 'reports.export'),
#     ]
#
#     for role, permission in test_cases:
#         try:
#             has_perm = resolver.check_permission(role, permission)
#             print(f"   Role '{role}' has '{permission}': {has_perm}")
#         except RoleNotFoundError as e:
#             print(f"   Error checking {role}: {e}")
#
#     # Example 3: Cache demonstration
#
#     import time
#
#     # First call (uncached)
#     start = time.perf_counter()
#     resolver.get_role_permissions('user')
#     first_call_time = time.perf_counter() - start
#
#     # Second call (cached)
#     start = time.perf_counter()
#     resolver.get_role_permissions('user')
#     second_call_time = time.perf_counter() - start
#
#     print(f"   First call: {first_call_time:.6f}s")
#     print(f"   Second call: {second_call_time:.6f}s")
#     print(f"   Cache speedup: {first_call_time/second_call_time:.1f}x")
#
#     # Example 4: Cache clearing
#     print(f"   Cache size before: {len(resolver._permissions_cache)} roles")
#     resolver.clear_cache('user')
#     print(f"   Cache size after clearing 'user': {len(resolver._permissions_cache)} roles")
#
#     resolver.clear_cache()
#     print(f"   Cache size after clearing all: {len(resolver._permissions_cache)} roles")
