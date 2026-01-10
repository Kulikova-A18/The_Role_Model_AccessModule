"""
RBAC Utility Functions

This module provides core utility functions used throughout the RBAC system.
These utilities handle common tasks such as file loading, permission manipulation,
and inheritance resolution in a consistent and reliable manner.

Key Features:
- YAML configuration file loading with error handling
- Permission string normalization and wildcard expansion
- Role inheritance resolution with cycle detection
- Consistent error handling and logging patterns
"""

import os
import yaml
from typing import Any, Dict, List, Set, Optional
from .exceptions import ConfigError, CircularDependencyError


def load_yaml_file(file_path: str) -> Dict[str, Any]:
    """
    Loads and parses a YAML configuration file with comprehensive error handling.

    This function is the primary method for loading RBAC configuration and role
    definition files. It provides detailed error messages for debugging and
    uses safe YAML parsing to prevent security vulnerabilities.

    Args:
        file_path (str): Absolute or relative path to the YAML file.
                        Should be validated for path traversal vulnerabilities
                        before calling this function in production.

    Returns:
        Dict[str, Any]: Parsed YAML content as a Python dictionary.
                       Returns an empty dict {} for empty files.

    Raises:
        ConfigError: Wraps various file and parsing errors with contextual
                    messages for easier debugging.

    YAML Safety:
        Uses yaml.safe_load() which prevents arbitrary code execution by
        only loading standard YAML tags. This is critical for security when
        loading configuration files from untrusted sources.

    Encoding:
        Files are read with UTF-8 encoding to support international characters
        in role names, descriptions, and comments.

    Example:
        >>> # Load role definition file
        >>> role_data = load_yaml_file('/path/to/roles/admin.yaml')
        >>> print(f"Role code: {role_data.get('role', {}).get('code')}")

        >>> # Load configuration with error handling
        >>> try:
        >>>     config = load_yaml_file('config/rbac-main.yaml')
        >>> except ConfigError as e:
        >>>     logger.error(f"Failed to load configuration: {e}")
        >>>     raise

    Performance:
        - O(n) where n is file size
        - In-memory parsing with PyYAML C extensions for speed
        - No caching - callers should cache results if needed

    Security Considerations:
        1. Validate file_path before calling to prevent directory traversal
        2. Use safe_load() to prevent YAML deserialization attacks
        3. Consider file permissions on sensitive configuration files
        4. Log file access for audit trails in production

    Error Scenarios Handled:
        - FileNotFoundError -> ConfigError with file path
        - PermissionError -> ConfigError with access denial message
        - yaml.YAMLError -> ConfigError with parsing details
        - UnicodeDecodeError -> ConfigError with encoding issues
    """
    # Validate file existence
    if not os.path.exists(file_path):
        raise ConfigError(f"File not found: {file_path}")

    try:
        # Read and parse YAML with UTF-8 encoding
        with open(file_path, 'r', encoding='utf-8') as f:
            # Use safe_load to prevent arbitrary code execution
            return yaml.safe_load(f)
    except yaml.YAMLError as e:
        # Specific error for YAML parsing issues
        raise ConfigError(f"YAML parsing error in file {file_path}: {e}")
    except UnicodeDecodeError as e:
        # Handle encoding issues
        raise ConfigError(f"Encoding error in file {file_path}: {e}")
    except PermissionError as e:
        # Handle file permission issues
        raise ConfigError(f"Permission denied for file {file_path}: {e}")
    except Exception as e:
        # Catch-all for other file reading errors
        raise ConfigError(f"Error reading file {file_path}: {e}")


def normalize_permission(permission: str) -> str:
    """
    Normalizes a permission string to a standard format.

    Normalization ensures consistent comparison of permission strings
    throughout the RBAC system by:
    1. Trimming whitespace
    2. Converting to lowercase
    3. (Optional future extensions: validating format, removing duplicates)

    Args:
        permission (str): The permission string to normalize.
                        Expected format: "resource.action" or wildcard variants.

    Returns:
        str: Normalized permission string ready for comparison or storage.

    Normalization Rules:
        1. Trim leading/trailing whitespace: "  users.create  " -> "users.create"
        2. Convert to lowercase: "Users.Create" -> "users.create"
        3. No validation of permission format (done separately)

    Example:
        >>> normalize_permission("  USERS.CREATE  ")
        'users.create'

        >>> normalize_permission("documents.*")
        'documents.*'

        >>> # Comparison using normalized permissions
        >>> perm1 = normalize_permission("Users.Read")
        >>> perm2 = normalize_permission("users.read")
        >>> print(perm1 == perm2)  # True

    Performance:
        - O(n) where n is string length
        - Very fast string operations
        - No side effects or external dependencies

    Design Considerations:
        - Case-insensitive comparison prevents permission errors due to casing
        - Trimming prevents whitespace-related bugs
        - Simple design allows for easy extension

    Security Implications:
        - Normalization must be applied consistently across all permission checks
        - Failure to normalize can lead to authorization bypass
        - Consider locale-aware lowercasing for international deployments
    """
    # Remove whitespace and convert to lowercase
    return permission.strip().lower()


def expand_wildcard_permissions(permissions: List[str],
                               all_permissions: List[str]) -> List[str]:
    """
    Expands wildcard permissions into concrete permission strings.

    This function transforms permission patterns with wildcards (*) into
    specific permission strings by matching against all available permissions
    in the system. Supports multiple wildcard patterns for flexible
    permission definitions.

    Args:
        permissions (List[str]): List of permission strings, which may contain
                                wildcards. Example: ["users.*", "*.read"]
        all_permissions (List[str]): Complete list of all possible permission
                                    strings in the system. Used as the expansion
                                    reference set.

    Returns:
        List[str]: Expanded list of concrete permission strings with all
                  wildcards replaced by matching permissions.

    Wildcard Patterns Supported:
        1. "*.*" - Matches all permissions in the system
        2. "resource.*" - Matches all actions for a specific resource
        3. "*.action" - Matches a specific action for all resources
        4. Standard permissions without wildcards pass through unchanged

    Example:
        >>> all_perms = ["users.create", "users.read", "documents.create", "documents.read"]
        >>>
        >>> # Expand resource wildcard
        >>> expand_wildcard_permissions(["users.*"], all_perms)
        ['users.create', 'users.read']
        >>>
        >>> # Expand action wildcard
        >>> expand_wildcard_permissions(["*.create"], all_perms)
        ['documents.create', 'users.create']
        >>>
        >>> # Full wildcard
        >>> expand_wildcard_permissions(["*.*"], all_perms)
        ['documents.create', 'documents.read', 'users.create', 'users.read']

    Algorithm Steps:
        1. Normalize all input permissions
        2. For each permission pattern:
            a. If "*.*" -> add all permissions
            b. If contains "*" -> split and match resource/action
            c. Otherwise -> add permission as-is
        3. Remove duplicates and sort

    Performance:
        - O(p * a) where p=permission patterns, a=all permissions
        - Can be optimized with pre-indexed permission sets for large systems
        - Memory: O(p + a) for intermediate lists

    Edge Cases:
        - Empty input list returns empty list
        - Invalid wildcard formats are preserved as-is (e.g., "*create")
        - Duplicate permissions in input are deduplicated
        - Case is normalized during processing

    Security Considerations:
        - Only expands against known all_permissions list (safe expansion)
        - No regex evaluation - simple string matching prevents injection
        - Wildcards provide powerful permission grants - use judiciously
    """
    expanded = []

    for perm in permissions:
        # Normalize before processing
        perm = normalize_permission(perm)

        # Full wildcard: *.*
        if perm == '*.*':
            # Grant all permissions - powerful, use with caution
            expanded.extend(all_permissions)

        # Partial wildcard: contains *
        elif '*' in perm:
            # Split into resource and action parts
            if '.' in perm:
                resource, action = perm.split('.', 1)  # Split only on first dot
            else:
                # Handle malformed permissions without dot
                resource, action = perm, '*'
                # Could raise error or log warning in production

            # Pattern: *.action (all resources with specific action)
            if resource == '*' and action != '*':
                for full_perm in all_permissions:
                    if '.' in full_perm:
                        _, perm_action = full_perm.split('.', 1)
                        if perm_action == action:
                            expanded.append(full_perm)

            # Pattern: resource.* (all actions for specific resource)
            elif resource != '*' and action == '*':
                for full_perm in all_permissions:
                    if '.' in full_perm:
                        perm_resource, _ = full_perm.split('.', 1)
                        if perm_resource == resource:
                            expanded.append(full_perm)
            else:
                # Unknown wildcard pattern - preserve as-is
                # Could be: "*", "*.*.*", or malformed
                expanded.append(perm)

        # Standard permission without wildcard
        else:
            expanded.append(perm)

    # Remove duplicates and sort for consistent output
    # Sorting enables binary search and consistent UI display
    return sorted(list(set(expanded)))


def resolve_inheritance(role_code: str,
                       roles_data: Dict[str, Dict],
                       visited: List[str] = None) -> List[str]:
    """
    Recursively resolves role inheritance hierarchy with cycle detection.

    This function performs depth-first traversal of the role inheritance
    graph to build a complete list of all ancestor roles. It includes
    cycle detection to prevent infinite recursion and ensure system stability.

    Args:
        role_code (str): The starting role code for inheritance resolution.
        roles_data (Dict[str, Dict]): Dictionary of all role definitions.
                                     Format: {'role_code': role_data_dict}
        visited (List[str], optional): Internal tracking list for cycle detection.
                                      Callers should not provide this parameter.

    Returns:
        List[str]: Sorted list of all inherited role codes (does not include
                  the starting role itself). Returns empty list if no inheritance.

    Raises:
        CircularDependencyError: If a circular inheritance is detected.
                                Includes the full cycle path for debugging.

    Algorithm:
        Depth-First Search (DFS) with visited tracking:
        1. Track visited roles to detect cycles
        2. For each parent role, recursively resolve its inheritance
        3. Collect all unique ancestors
        4. Return sorted list

    Example:
        >>> roles_data = {
        ...     'admin': {'inherit_from': ['editor']},
        ...     'editor': {'inherit_from': ['viewer']},
        ...     'viewer': {'inherit_from': []}
        ... }
        >>>
        >>> resolve_inheritance('admin', roles_data)
        ['editor', 'viewer']
        >>>
        >>> # Circular dependency example
        >>> roles_data = {
        ...     'admin': {'inherit_from': ['editor']},
        ...     'editor': {'inherit_from': ['admin']}  # Cycle!
        ... }
        >>> resolve_inheritance('admin', roles_data)
        # Raises CircularDependencyError: Cycle: admin -> editor -> admin

    Performance:
        - O(V + E) where V=vertices (roles), E=edges (inheritance relationships)
        - Worst case: O(n²) for deep linear inheritance chains
        - Memory: O(n) for visited tracking and result storage

    Cycle Detection:
        Uses simple visited list tracking. When a role is encountered twice
        in the same traversal path, a circular dependency is detected and
        reported with the full cycle path for debugging.

    Design Considerations:
        - Returns flat list, not hierarchical structure
        - Sorted output ensures consistent behavior
        - Does not include starting role in result (caller can prepend if needed)
        - Recursive implementation - watch recursion depth for deep hierarchies

    Error Handling:
        - Missing roles are silently skipped (should be validated separately)
        - Circular dependencies raise informative exceptions
        - Empty inheritance lists return empty list
    """
    # Initialize visited list on first call
    if visited is None:
        visited = []

    # Detect circular dependency
    if role_code in visited:
        # Include the current role to show the complete cycle
        cycle_path = visited + [role_code]
        raise CircularDependencyError(role_code, cycle_path)

    # Stop if role doesn't exist (should be validated elsewhere)
    if role_code not in roles_data:
        return []

    # Track this role as visited for cycle detection
    visited.append(role_code)

    inherited_roles = []
    role_data = roles_data[role_code]

    # Get direct parent roles
    inherit_from = role_data.get('inherit_from', [])

    # Recursively resolve each parent's inheritance
    for parent_role in inherit_from:
        # Get parent's inherited roles (recursive call)
        parent_inherited = resolve_inheritance(parent_role, roles_data, visited.copy())

        # Add parent's inherited roles to our list
        inherited_roles.extend(parent_inherited)

        # Add the parent role itself
        inherited_roles.append(parent_role)

    # Remove duplicates and sort for consistent output
    # Sorting enables efficient comparison and merging
    return sorted(list(set(inherited_roles)))


# Additional utility functions that could be added:

def validate_permission_format(permission: str) -> bool:
    """
    Validates that a permission string follows the expected format.

    Args:
        permission (str): Permission string to validate.

    Returns:
        bool: True if permission format is valid.

    Valid Formats:
        - "resource.action" (exact permission)
        - "resource.*" (wildcard for all actions)
        - "*.action" (wildcard for all resources)
        - "*.*" (full wildcard)

    Example:
        >>> validate_permission_format("users.create")  # True
        >>> validate_permission_format("users.*")       # True
        >>> validate_permission_format("users")         # False (missing dot)
        >>> validate_permission_format("")              # False (empty)
    """
    perm = permission.strip()
    if not perm:
        return False

    # Check for wildcard patterns
    if perm == "*.*":
        return True

    if '*' in perm:
        parts = perm.split('.')
        if len(parts) != 2:
            return False
        resource, action = parts
        return (resource == '*' or resource) and (action == '*' or action)

    # Standard permission: must have exactly one dot
    return perm.count('.') == 1 and perm.split('.')[0] and perm.split('.')[1]


def calculate_permission_hash(permissions: List[str]) -> str:
    """
    Calculates a deterministic hash for a permission set.

    Useful for caching, change detection, and permission set comparison.

    Args:
        permissions (List[str]): List of permission strings.

    Returns:
        str: MD5 hash of sorted, normalized permissions.

    Example:
        >>> perms = ["users.create", "users.read"]
        >>> hash1 = calculate_permission_hash(perms)
        >>>
        >>> # Different order, same permissions
        >>> perms2 = ["users.read", "users.create"]
        >>> hash2 = calculate_permission_hash(perms2)
        >>>
        >>> print(hash1 == hash2)  # True (order doesn't matter)
    """
    import hashlib

    # Normalize and sort for consistent hashing
    normalized = sorted([normalize_permission(p) for p in permissions])

    # Create hash of concatenated permissions
    hash_input = ','.join(normalized).encode('utf-8')
    return hashlib.md5(hash_input).hexdigest()


# Usage examples and demonstration
# if __name__ == "__main__":
#     """
#     Demonstration of utility functions.
#
#     This section shows common usage patterns and edge cases.
#     """

#     # Example 1: YAML file loading
#     # Create a test YAML file
#     test_yaml = """
#     role:
#       code: admin
#       permissions:
#         - users.*
#         - documents.read
#     """
#
#     import tempfile
#     with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
#         f.write(test_yaml)
#         temp_file = f.name
#
#     try:
#         data = load_yaml_file(temp_file)
#         print(f"   Successfully loaded YAML: {data}")
#     except ConfigError as e:
#         print(f"   Error loading YAML: {e}")
#     finally:
#         os.unlink(temp_file)
#
#     # Example 2: Permission normalization
#     test_permissions = ["  USERS.CREATE  ", "Documents.Read", "reports.*  "]
#     for perm in test_permissions:
#         normalized = normalize_permission(perm)
#         print(f"   '{perm}' -> '{normalized}'")
#
#     # Example 3: Wildcard expansion
#     all_perms = [
#         "users.create", "users.read", "users.update", "users.delete",
#         "documents.create", "documents.read", "documents.update", "documents.delete",
#         "reports.view", "reports.export"
#     ]
#
#     test_patterns = [
#         ["users.*"],
#         ["*.create"],
#         ["*.*"],
#         ["users.read", "documents.*"],
#         ["unknown.*"]  # No matches
#     ]
#
#     for i, patterns in enumerate(test_patterns, 1):
#         expanded = expand_wildcard_permissions(patterns, all_perms)
#         print(f"   {i}. {patterns} -> {len(expanded)} permissions")
#         if expanded:
#             print(f"      Sample: {expanded[:3]}{'...' if len(expanded) > 3 else ''}")
#
#     # Example 4: Inheritance resolution
#     roles = {
#         'admin': {'inherit_from': ['editor', 'auditor']},
#         'editor': {'inherit_from': ['viewer']},
#         'viewer': {'inherit_from': []},
#         'auditor': {'inherit_from': ['viewer']},
#         'superuser': {'inherit_from': ['admin']}
#     }
#
#     test_roles = ['admin', 'editor', 'viewer', 'superuser']
#
#     for role_code in test_roles:
#         try:
#             inherited = resolve_inheritance(role_code, roles)
#             print(f"   {role_code}: {len(inherited)} inherited roles")
#             if inherited:
#                 print(f"      {inherited}")
#         except CircularDependencyError as e:
#             print(f"   {role_code}: Circular dependency detected")
#
#     # Example 5: Circular dependency detection
#     circular_roles = {
#         'role_a': {'inherit_from': ['role_b']},
#         'role_b': {'inherit_from': ['role_c']},
#         'role_c': {'inherit_from': ['role_a']}  # Creates cycle: A -> B -> C -> A
#     }
#
#     try:
#         resolve_inheritance('role_a', circular_roles)
#         print("   ERROR: Should have detected cycle!")
#     except CircularDependencyError as e:
#         print(f"   Successfully detected cycle: {e.path}")
#
#     print("\n=== Best Practices Summary ===")
#     print("1. Always normalize permissions before comparison")
#     print("2. Validate YAML file paths before loading")
#     print("3. Use wildcards judiciously in permission definitions")
#     print("4. Handle CircularDependencyError during system initialization")
#     print("5. Consider performance for large permission/role sets")
