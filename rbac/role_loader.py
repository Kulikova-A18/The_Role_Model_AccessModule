"""
RBAC Role Loader and Management System

This module provides a comprehensive role loading and management system for RBAC.
It handles loading role definitions from YAML files, validating role structures,
managing role inheritance hierarchies, and providing role data to other system components.

Key Features:
- Loads role definitions from multiple YAML files
- Validates role structure and inheritance chains
- Detects and prevents circular dependencies
- Caches role data and inheritance chains for performance
- Provides singleton access pattern for application-wide use
"""

import os
from typing import Dict, Any, List, Optional, Set
from .utils import load_yaml_file, resolve_inheritance
from .validator import RoleValidator
from .exceptions import RoleNotFoundError, ValidationError, CircularDependencyError
from .config_loader import get_config_loader


class RoleLoader:
    """
    Central role definition loader and manager for RBAC system.

    This class is responsible for:
    1. Loading role definitions from YAML files in configured directories
    2. Validating role structure and permissions
    3. Managing role inheritance hierarchies
    4. Providing cached access to role data
    5. Detecting circular dependencies in inheritance

    Attributes:
        config_loader (ConfigLoader): Configuration loader instance
        _roles_data (Optional[Dict[str, Dict]]): Cache of all loaded role data
        _role_data_cache (Dict[str, Dict]): Cache for individual role data access
        _inherited_roles_cache (Dict[str, List[str]]): Cache for role inheritance chains

    Design Patterns:
        - Repository pattern: Central access point for role data
        - Singleton pattern: Global instance via get_role_loader()
        - Lazy loading: Roles loaded on-demand and cached
        - Validation: Comprehensive role structure validation
    """

    def __init__(self):
        """
        Initializes the RoleLoader with dependencies and empty caches.

        Dependencies:
            config_loader (ConfigLoader): Provides configuration and file paths
                                          for role definition discovery.

        Cache Initialization:
            _roles_data: Main cache for all roles (None until first load)
            _role_data_cache: Individual role data cache (speeds up repeated lookups)
            _inherited_roles_cache: Inheritance chain cache (computationally expensive)

        Performance Considerations:
            - Caches grow with number of roles and inheritance depth
            - No automatic cache invalidation (reload needed on role changes)
            - Thread safety: Not thread-safe during initial load

        Example:
            >>> loader = RoleLoader()
            >>> # Dependencies are automatically loaded
            >>> print(f"Config loader: {type(loader.config_loader)}")

        Best Practices:
            - Clear caches after role definition updates
            - Monitor cache sizes in production
            - Consider implementing TTL for dynamic role systems
        """
        self.config_loader = get_config_loader()
        self._roles_data = None  # Main cache for all roles (lazy loaded)
        self._role_data_cache = {}  # Individual role data cache
        self._inherited_roles_cache = {}  # Inheritance chain cache

    def load_all_roles(self) -> Dict[str, Dict]:
        """
        Loads and validates all role definitions from YAML files.

        This method performs the following operations:
        1. Discovers role definition files via ConfigLoader
        2. Loads and parses YAML files
        3. Validates each role's structure
        4. Checks for unique role codes
        5. Validates inheritance relationships
        6. Caches results for subsequent calls

        Returns:
            Dict[str, Dict]: Dictionary mapping role codes to role data dictionaries.
                            Structure: {'role_code': {'code': str, 'permissions': List[str], ...}}

        Raises:
            ValidationError: If role structure validation fails
            CircularDependencyError: If circular inheritance is detected

        File Discovery:
            Uses ConfigLoader to find role files in:
            - System roles directory (core, unchangeable roles)
            - Custom roles directory (user-defined, override system)

        Validation Pipeline:
            1. File structure validation (must contain 'role' key)
            2. Role structure validation (RoleValidator.validate_role_structure())
            3. Inheritance validation (_validate_inheritance())

        Example:
            >>> roles = loader.load_all_roles()
            >>> print(f"Loaded {len(roles)} roles")
            >>> admin_role = roles.get('admin')
            >>> print(f"Admin permissions: {admin_role.get('permissions', [])[:3]}")

        Error Handling:
            - Continues loading other files if one file fails
            - Logs warnings for non-critical issues
            - Raises ValidationError for critical validation failures

        Performance:
            - First call: O(n * f) where n=files, f=file size
            - Subsequent calls: O(1) from cache
        """
        # Return cached data if already loaded
        if self._roles_data is not None:
            return self._roles_data

        # Get list of role definition files from configuration
        role_files = self.config_loader.get_role_file_paths()
        all_roles = {}

        # Process each role definition file
        for file_path in role_files:
            try:
                # Load YAML file content
                role_data = load_yaml_file(file_path)

                # Validate file contains required 'role' section
                if 'role' not in role_data:
                    print(f"Warning: File {os.path.basename(file_path)} missing 'role' section, skipping")
                    continue

                role_info = role_data['role']

                # Validate role structure against schema
                RoleValidator.validate_role_structure(role_info)

                role_code = role_info['code']

                # Check for duplicate role codes (last wins)
                if role_code in all_roles:
                    print(f"Warning: Role '{role_code}' already loaded from another file, overwriting")

                all_roles[role_code] = role_info

            except Exception as e:
                # Log error but continue processing other files
                print(f"Error loading role from {os.path.basename(file_path)}: {e}")
                # In production, consider structured logging instead of print

        # Validate inheritance relationships after all roles are loaded
        self._validate_inheritance(all_roles)

        # Cache the loaded roles
        self._roles_data = all_roles
        return all_roles

    def _validate_inheritance(self, roles_data: Dict[str, Dict]) -> None:
        """
        Validates inheritance relationships across all loaded roles.

        This internal method ensures:
        1. All inherited roles exist in the system
        2. No circular dependencies exist in inheritance chains
        3. Inheritance hierarchy is consistent

        Args:
            roles_data (Dict[str, Dict]): Dictionary of all loaded roles
                                          Format: {'role_code': role_data_dict}

        Raises:
            ValidationError: If inheritance validation fails

        Validation Steps:
            1. Check that all referenced parent roles exist
            2. Detect circular dependencies using resolve_inheritance()

        Circular Dependency Detection:
            Uses topological sorting or DFS to detect cycles in inheritance graph

        Example:
            >>> # Valid inheritance:
            >>> # admin -> editor -> viewer (chain)
            >>> #
            >>> # Invalid inheritance (circular):
            >>> # admin -> editor -> admin (cycle)
            >>> #
            >>> # Invalid inheritance (missing parent):
            >>> # admin -> super_admin (if super_admin doesn't exist)

        Performance:
            O(n * d) where n=number of roles, d=inheritance depth
            Cached after first validation

        Design Considerations:
            - Validation occurs after all roles are loaded
            - Enforces referential integrity of inheritance relationships
            - Provides clear error messages for debugging
        """
        for role_code, role_data in roles_data.items():
            inherit_from = role_data.get('inherit_from', [])

            # Check each parent role exists
            for parent_role in inherit_from:
                if parent_role not in roles_data:
                    raise ValidationError(
                        f"Role '{role_code}' inherits from non-existent role '{parent_role}'"
                    )

                # Detect circular dependencies
                try:
                    resolve_inheritance(role_code, roles_data)
                except CircularDependencyError as e:
                    raise ValidationError(f"Circular dependency in inheritance: {e}")

    def get_role_data(self, role_code: str) -> Dict[str, Any]:
        """
        Retrieves data for a specific role by its code.

        Args:
            role_code (str): Unique identifier of the role.
                           Case-sensitive and must match role definition.

        Returns:
            Dict[str, Any]: Complete role data dictionary including:
                           - code: Role identifier
                           - name: Human-readable role name (optional)
                           - description: Role description (optional)
                           - permissions: List of permission strings
                           - inherit_from: List of parent role codes

        Raises:
            RoleNotFoundError: If the role code doesn't exist

        Caching Strategy:
            - First lookup: Loads all roles, caches specific role data
            - Subsequent lookups: O(1) from _role_data_cache

        Example:
            >>> role_data = loader.get_role_data('admin')
            >>> print(f"Role: {role_data['name']}")
            >>> print(f"Permissions count: {len(role_data.get('permissions', []))}")
            >>> print(f"Inherits from: {role_data.get('inherit_from', [])}")

        Error Handling:
            - RoleNotFoundError provides clear debugging information
            - All exceptions propagate for caller handling

        Use Cases:
            - Display role details in admin UI
            - Permission resolution calculations
            - Role editing and management interfaces
        """
        # Check individual role cache first
        if role_code in self._role_data_cache:
            return self._role_data_cache[role_code]

        # Load all roles (cached after first call)
        all_roles = self.load_all_roles()

        # Verify role exists
        if role_code not in all_roles:
            raise RoleNotFoundError(role_code)

        role_data = all_roles[role_code]

        # Cache for future requests
        self._role_data_cache[role_code] = role_data

        return role_data

    def get_inherited_roles(self, role_code: str) -> List[str]:
        """
        Retrieves the complete inheritance chain for a role.

        This method returns a flat list of all ancestor roles in the hierarchy,
        following the inheritance chain to its root.

        Args:
            role_code (str): The role to get inheritance for

        Returns:
            List[str]: Flat list of role codes representing the complete
                      inheritance chain, including the role itself.

        Raises:
            RoleNotFoundError: If the role doesn't exist
            CircularDependencyError: If circular inheritance detected

        Algorithm:
            Uses resolve_inheritance() utility which performs:
            1. Depth-first traversal of inheritance graph
            2. Cycle detection
            3. Topological ordering

        Example:
            >>> # Given: admin -> editor -> viewer
            >>> chain = loader.get_inherited_roles('admin')
            >>> print(chain)  # ['admin', 'editor', 'viewer']

            >>> # Given: user -> (no parents)
            >>> chain = loader.get_inherited_roles('user')
            >>> print(chain)  # ['user']

        Caching:
            Inheritance resolution is computationally expensive for deep hierarchies,
            so results are aggressively cached.

        Performance:
            - First call: O(n + e) where n=nodes, e=edges in inheritance graph
            - Subsequent calls: O(1) from cache
        """
        # Check inheritance cache first
        if role_code in self._inherited_roles_cache:
            return self._inherited_roles_cache[role_code]

        # Load all roles
        all_roles = self.load_all_roles()

        # Verify role exists
        if role_code not in all_roles:
            raise RoleNotFoundError(role_code)

        try:
            # Resolve complete inheritance chain
            inherited = resolve_inheritance(role_code, all_roles)

            # Cache the result
            self._inherited_roles_cache[role_code] = inherited
            return inherited

        except CircularDependencyError as e:
            # Re-raise with context
            raise

    def role_exists(self, role_code: str) -> bool:
        """
        Checks if a role exists in the system.

        Args:
            role_code (str): Role code to check

        Returns:
            bool: True if role exists, False otherwise

        Example:
            >>> if loader.role_exists('admin'):
            ...     print("Admin role exists")
            ... else:
            ...     print("Admin role not found")

        Performance:
            O(1) after first load (from cache)

        Use Cases:
            - Input validation for role assignments
            - Conditional logic based on role availability
            - Admin interface role management

        Error Tolerance:
            Returns False for any error (safe for use in conditionals)
        """
        try:
            all_roles = self.load_all_roles()
            return role_code in all_roles
        except Exception:
            # Return False for any error (safe default)
            return False

    def get_all_role_codes(self) -> List[str]:
        """
        Returns a sorted list of all available role codes.

        Returns:
            List[str]: Alphabetically sorted list of role codes

        Example:
            >>> all_roles = loader.get_all_role_codes()
            >>> print(f"Available roles: {', '.join(all_roles)}")

        Performance:
            O(n log n) for sorting, where n=number of roles

        Use Cases:
            - Role selection dropdowns in UI
            - Role enumeration for documentation
            - System health checks
            - Permission matrix generation
        """
        all_roles = self.load_all_roles()
        return sorted(list(all_roles.keys()))

    def clear_cache(self) -> None:
        """
        Clears all internal caches, forcing reload on next access.

        Use this method when:
        1. Role definitions have been updated on disk
        2. Configuration has changed (role file locations)
        3. Memory management requires cache clearing
        4. Debugging caching issues

        Example:
            >>> # After updating role files
            >>> update_role_definitions()
            >>> loader.clear_cache()
            >>> # Next call will reload from disk

        Side Effects:
            - All subsequent method calls will reload data
            - Temporary performance hit on next access
            - Memory is freed from caches
        """
        self._roles_data = None
        self._role_data_cache.clear()
        self._inherited_roles_cache.clear()


# Global singleton instance for application-wide access
_role_loader: Optional[RoleLoader] = None


def get_role_loader() -> RoleLoader:
    """
    Returns the global singleton instance of RoleLoader.

    Returns:
        RoleLoader: The global role loader instance

    Pattern:
        Singleton pattern ensures consistent role data access
        across the entire application with shared caching.

    Thread Safety:
        Initial creation is not thread-safe. Recommended usage:
        1. Initialize during application startup
        2. Access via singleton in all components

    Example:
        >>> # Application startup (main thread)
        >>> from rbac.role_loader import get_role_loader

        >>> # In service classes or request handlers
        >>> loader = get_role_loader()
        >>> admin_role = loader.get_role_data('admin')
        >>> inherited = loader.get_inherited_roles('admin')

    Best Practices:
        1. Call during application initialization
        2. Clear cache after role updates (via webhook or admin action)
        3. Monitor memory usage of caches in production
        4. Consider implementing cache size limits for large systems
    """
    global _role_loader
    if _role_loader is None:
        _role_loader = RoleLoader()
    return _role_loader


# Usage examples and demonstration
# if __name__ == "__main__":
#     """
#     Demonstration of RoleLoader functionality.
#
#     This section shows common usage patterns and best practices.
#     """

#     # Get global instance
#     loader = get_role_loader()
#
#     # Example 1: Load all roles
#     try:
#         all_roles = loader.load_all_roles()
#         print(f"   Successfully loaded {len(all_roles)} roles")
#         if all_roles:
#             sample_roles = list(all_roles.keys())[:3]
#             print(f"   Sample roles: {', '.join(sample_roles)}")
#     except ValidationError as e:
#         print(f"   Validation error: {e}")
#     except CircularDependencyError as e:
#         print(f"   Circular dependency: {e}")
#
#     # Example 2: Get specific role data
#
#     test_roles = ['admin', 'editor', 'viewer', 'non_existent']
#
#     for role_code in test_roles:
#         try:
#             role_data = loader.get_role_data(role_code)
#             permissions = role_data.get('permissions', [])
#             print(f"   Role '{role_code}': {len(permissions)} permissions")
#             if permissions:
#                 print(f"     Sample: {permissions[:2]}")
#         except RoleNotFoundError as e:
#             print(f"   Role '{role_code}' not found: {e}")
#
#     # Example 3: Get inheritance chain
#
#     for role_code in ['admin', 'editor']:
#         try:
#             inherited = loader.get_inherited_roles(role_code)
#             print(f"   Role '{role_code}' inheritance: {len(inherited)} roles")
#             print(f"     Chain: {' -> '.join(inherited)}")
#         except (RoleNotFoundError, CircularDependencyError) as e:
#             print(f"   Error for '{role_code}': {e}")
#
#     # Example 4: Role existence check
#     check_roles = ['admin', 'super_admin', 'guest']
#     for role_code in check_roles:
#         exists = loader.role_exists(role_code)
#         print(f"   Role '{role_code}' exists: {exists}")
#
#     # Example 5: Get all role codes
#     all_codes = loader.get_all_role_codes()
#     print(f"   Total: {len(all_codes)} roles")
#     if all_codes:
#         print(f"   List: {', '.join(all_codes)}")
#
#     # Example 6: Cache demonstration
#     import time
#
#     # First call (uncached)
#     start = time.perf_counter()
#     loader.get_role_data('admin')
#     first_call = time.perf_counter() - start
#
#     # Second call (cached)
#     start = time.perf_counter()
#     loader.get_role_data('admin')
#     second_call = time.perf_counter() - start
#
#     print(f"   First get_role_data: {first_call:.6f}s")
#     print(f"   Second get_role_data: {second_call:.6f}s")
#     print(f"   Cache speedup: {first_call/second_call:.1f}x")
#
#     # Example 7: Cache clearing
#
#     print(f"   Cache sizes before clear:")
#     print(f"     _roles_data: {'loaded' if loader._roles_data else 'empty'}")
#     print(f"     _role_data_cache: {len(loader._role_data_cache)} entries")
#     print(f"     _inherited_roles_cache: {len(loader._inherited_roles_cache)} entries")
#
#     loader.clear_cache()
#
#     print(f"   Cache sizes after clear:")
#     print(f"     _roles_data: {'loaded' if loader._roles_data else 'empty'}")
#     print(f"     _role_data_cache: {len(loader._role_data_cache)} entries")
#     print(f"     _inherited_roles_cache: {len(loader._inherited_roles_cache)} entries")
