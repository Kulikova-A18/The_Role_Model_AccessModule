"""
RBAC Data Validation System

This module provides comprehensive validation for RBAC data structures including
role definitions, configuration files, and permission formats. It ensures data
integrity, security, and consistency throughout the RBAC system.

Key Features:
- Role structure validation with detailed error messages
- Permission format validation with wildcard support
- Configuration schema validation
- Customizable validation rules with allow lists
- Consistent validation error reporting
"""

import re
from typing import Dict, Any, List, Optional, Pattern
from .exceptions import ValidationError


class RoleValidator:
    """
    Validator for role definition structures and data integrity.

    This class provides static methods to validate role definitions against
    a defined schema. It ensures that role data imported from YAML files
    meets system requirements for type safety, format correctness, and
    business rule compliance.

    Validation Categories:
        1. Structural validation (required fields, types)
        2. Format validation (codes, permissions)
        3. Business rule validation (levels, inheritance)
        4. Security validation (permission formats)

    Class Attributes:
        ROLE_CODE_PATTERN (Pattern): Regular expression for validating
                                    role code format. Ensures codes are
                                    lowercase, alphanumeric with underscores,
                                    and start with a letter.
    """

    # Regular expression for validating role code format
    # Pattern explanation:
    # ^           - Start of string
    # [a-z]       - First character must be lowercase letter
    # [a-z0-9_]*  - Subsequent characters can be lowercase letters, digits, or underscores
    # $           - End of string
    ROLE_CODE_PATTERN: Pattern = re.compile(r'^[a-z][a-z0-9_]*$')

    @staticmethod
    def validate_role_structure(role_data: Dict[str, Any]) -> None:
        """
        Validates the complete structure of a role definition.

        This comprehensive validation method checks all aspects of a role
        definition to ensure it meets system requirements. It validates
        required fields, data types, formats, and business rules.

        Args:
            role_data (Dict[str, Any]): The role definition data to validate.
                                      Expected keys include:
                                      - code: Unique role identifier
                                      - name: Human-readable role name
                                      - description: Role description
                                      - category: Role category/group
                                      - level: Numeric access level (1-100)
                                      - permissions: List of permission strings
                                      - inherit_from: List of parent role codes

        Raises:
            ValidationError: If any validation check fails. The error message
                           includes specific details about what failed.

        Validation Stages:
            1. Required fields existence
            2. Data type validation for each field
            3. Format validation (role code pattern)
            4. Business rule validation (level range)
            5. Permission format validation
            6. Inheritance structure validation

        Example:
            >>> role_data = {
            ...     'code': 'admin',
            ...     'name': 'Administrator',
            ...     'description': 'System administrator',
            ...     'category': 'system',
            ...     'level': 100,
            ...     'permissions': ['users.*', 'documents.read'],
            ...     'inherit_from': ['editor']
            ... }
            >>>
            >>> try:
            ...     RoleValidator.validate_role_structure(role_data)
            ...     print("Role validation passed")
            ... except ValidationError as e:
            ...     print(f"Validation failed: {e}")

        Performance:
            - O(n + p) where n=role fields, p=permissions count
            - Early exit on first validation failure
            - No external dependencies or I/O

        Security Considerations:
            - Role code pattern prevents special characters that could cause issues
            - Level range prevents privilege escalation via overly high levels
            - Permission format validation prevents malformed permission strings
            - Type validation prevents injection attacks via unexpected data types
        """
        # Stage 1: Validate required fields
        required_fields = ['code', 'name', 'description', 'category', 'level']
        for field in required_fields:
            if field not in role_data:
                raise ValidationError(f"Missing required field '{field}' in role definition")

        # Stage 2: Validate role code format and type
        code = role_data['code']
        if not isinstance(code, str):
            raise ValidationError(f"Role code must be a string, got: {type(code)}")

        if not RoleValidator.ROLE_CODE_PATTERN.match(code):
            raise ValidationError(
                f"Invalid role code format: '{code}'. "
                f"Must contain only lowercase letters, digits, and underscores, "
                f"starting with a letter"
            )

        # Stage 3: Validate role level (business rule)
        level = role_data['level']
        if not isinstance(level, int):
            raise ValidationError(f"Role level must be an integer, got: {type(level)}")

        if not 1 <= level <= 100:
            raise ValidationError(f"Role level must be between 1-100, got: {level}")

        # Stage 4: Validate category type
        category = role_data['category']
        if not isinstance(category, str):
            raise ValidationError(f"Role category must be a string, got: {type(category)}")

        # Stage 5: Validate permissions structure
        permissions = role_data.get('permissions', [])
        if not isinstance(permissions, list):
            raise ValidationError(f"Permissions must be a list, got: {type(permissions)}")

        # Validate each permission string
        for perm in permissions:
            if not isinstance(perm, str):
                raise ValidationError(f"Permission must be a string, got: {type(perm)}")

            # Basic format validation for permissions
            # More detailed validation can be done with validate_permission_format()
            if perm != '*.*' and '*' not in perm and '.' not in perm:
                raise ValidationError(
                    f"Invalid permission format: '{perm}'. "
                    f"Expected format: 'resource.action' or wildcard pattern"
                )

        # Stage 6: Validate inheritance structure
        inherit_from = role_data.get('inherit_from', [])
        if not isinstance(inherit_from, list):
            raise ValidationError(f"Inheritance must be a list, got: {type(inherit_from)}")

        # Validate each parent role code
        for parent_role in inherit_from:
            if not isinstance(parent_role, str):
                raise ValidationError(f"Parent role code must be a string, got: {type(parent_role)}")

    @staticmethod
    def validate_permission_format(permission: str,
                                  allowed_resources: Optional[List[str]] = None,
                                  allowed_actions: Optional[List[str]] = None) -> bool:
        """
        Validates the format of a permission string with optional allow lists.

        This method validates that a permission string follows the expected
        format and optionally checks that resources and actions are from
        allowed lists. Supports both concrete permissions and wildcard patterns.

        Args:
            permission (str): The permission string to validate.
                            Expected formats:
                            - Concrete: "resource.action" (e.g., "users.create")
                            - Wildcards: "resource.*", "*.action", "*.*"
                            - Single wildcard: "*" (treated as "*.*")

            allowed_resources (Optional[List[str]]): List of valid resource names.
                                                    If provided, validates that
                                                    non-wildcard resources are in this list.

            allowed_actions (Optional[List[str]]): List of valid action names.
                                                  If provided, validates that
                                                  non-wildcard actions are in this list.

        Returns:
            bool: True if the permission format is valid and passes all checks.

        Validation Logic:
            1. Full wildcard "*.*" always valid
            2. Split into resource and action parts
            3. Validate wildcard positions (only resource or action can be wildcard)
            4. Check allowed lists if provided
            5. Return True if all checks pass

        Example:
            >>> # Basic format validation
            >>> RoleValidator.validate_permission_format("users.create")
            True
            >>>
            >>> # With allow lists
            >>> resources = ["users", "documents"]
            >>> actions = ["create", "read"]
            >>>
            >>> RoleValidator.validate_permission_format("users.create", resources, actions)
            True
            >>>
            >>> RoleValidator.validate_permission_format("unknown.create", resources, actions)
            False
            >>>
            >>> # Wildcard validation
            >>> RoleValidator.validate_permission_format("users.*", resources, actions)
            True
            >>> RoleValidator.validate_permission_format("*.create", resources, actions)
            True

        Edge Cases:
            - Empty string: Returns False
            - Single "*": Treated as "*.*"
            - Multiple dots: Returns False (e.g., "a.b.c")
            - Wildcard in both positions: Only "*.*" allowed

        Performance:
            - O(1) for simple validation
            - O(n) for allow list validation where n=list size
            - No side effects or state changes

        Security Applications:
            - Can be used to validate user-input permissions
            - Prevents permission injection via malformed strings
            - Ensures consistency between configured and used permissions
        """
        # Normalize single wildcard to full wildcard
        if permission == "*":
            permission = "*.*"

        # Full wildcard always valid
        if permission == '*.*':
            return True

        # Check for wildcard patterns
        if '*' in permission:
            # Split into resource and action parts
            parts = permission.split('.')
            if len(parts) != 2:
                return False

            resource, action = parts

            # Validate wildcard positions - only one can be wildcard
            if resource != '*' and action != '*':
                return False

            # Validate resource against allowed list (if not wildcard)
            if resource != '*' and allowed_resources:
                if resource not in allowed_resources:
                    return False

            # Validate action against allowed list (if not wildcard)
            if action != '*' and allowed_actions:
                if action not in allowed_actions:
                    return False

            return True
        else:
            # Regular permission without wildcards
            parts = permission.split('.')
            if len(parts) != 2:
                return False

            resource, action = parts

            # Validate resource against allowed list
            if allowed_resources and resource not in allowed_resources:
                return False

            # Validate action against allowed list
            if allowed_actions and action not in allowed_actions:
                return False

            return True


class ConfigValidator:
    """
    Validator for RBAC system configuration structures.

    This class validates the main system configuration to ensure it contains
    all required sections and settings for proper system operation.

    Validation Focus:
        1. Top-level structure validation
        2. Required section presence
        3. Critical configuration keys
        4. Type validation for configuration values

    Usage:
        Typically called during system initialization to validate that
        the configuration file is properly structured before proceeding
        with system startup.
    """

    @staticmethod
    def validate_main_config(config: Dict[str, Any]) -> None:
        """
        Validates the structure and content of the main RBAC configuration.

        This method ensures that the configuration dictionary contains
        all required sections and settings for the RBAC system to function
        properly. It validates the presence of required keys but does not
        validate the values within those sections (that's done elsewhere).

        Args:
            config (Dict[str, Any]): The configuration dictionary to validate.
                                   Expected to be loaded from rbac-main.yaml.

        Raises:
            ValidationError: If configuration structure is invalid or
                           missing required sections.

        Required Configuration Structure:
            {
                'system': {
                    'roles_directory': str,
                    'custom_roles_directory': str,
                    ... other optional system settings
                },
                'permissions': {
                    'basic': List[str],     # Basic actions (create, read, etc.)
                    'resources': List[str],  # Available resources
                    ... other permission settings
                },
                ... other optional sections
            }

        Example:
            >>> config = {
            ...     'system': {
            ...         'roles_directory': './roles',
            ...         'custom_roles_directory': './custom_roles'
            ...     },
            ...     'permissions': {
            ...         'basic': ['create', 'read', 'update', 'delete'],
            ...         'resources': ['users', 'documents', 'reports']
            ...     }
            ... }
            >>>
            >>> try:
            ...     ConfigValidator.validate_main_config(config)
            ...     print("Configuration validation passed")
            ... except ValidationError as e:
            ...     print(f"Configuration invalid: {e}")

        Validation Stages:
            1. Top-level type validation (must be dict)
            2. Required sections presence
            3. Required keys within each section
            4. Type validation for critical values

        Error Messages:
            Provides specific, actionable error messages indicating exactly
            what is missing or invalid in the configuration.

        Design Considerations:
            - Only validates structure, not values (value validation done separately)
            - Flexible enough to allow optional configuration sections
            - Early exit on first validation failure
            - Clear error messages for debugging
        """
        # Stage 1: Validate top-level structure
        if not isinstance(config, dict):
            raise ValidationError("Configuration must be a dictionary")

        # Stage 2: Validate required sections exist
        required_sections = ['system', 'permissions']
        for section in required_sections:
            if section not in config:
                raise ValidationError(f"Missing required section '{section}' in configuration")

        # Stage 3: Validate system section structure
        system = config['system']
        if not isinstance(system, dict):
            raise ValidationError("System section must be a dictionary")

        # Validate critical system configuration keys
        if 'roles_directory' not in system:
            raise ValidationError("Missing 'roles_directory' in system section")

        if 'custom_roles_directory' not in system:
            raise ValidationError("Missing 'custom_roles_directory' in system section")

        # Optional: Validate types of critical values
        if not isinstance(system.get('roles_directory'), str):
            raise ValidationError("roles_directory must be a string")

        if not isinstance(system.get('custom_roles_directory'), str):
            raise ValidationError("custom_roles_directory must be a string")

        # Stage 4: Validate permissions section structure
        permissions = config['permissions']
        if not isinstance(permissions, dict):
            raise ValidationError("Permissions section must be a dictionary")

        # Validate required permission configuration keys
        if 'basic' not in permissions:
            raise ValidationError("Missing 'basic' in permissions section")

        if 'resources' not in permissions:
            raise ValidationError("Missing 'resources' in permissions section")

        # Optional: Validate types of permission values
        if not isinstance(permissions.get('basic'), list):
            raise ValidationError("basic must be a list")

        if not isinstance(permissions.get('resources'), list):
            raise ValidationError("resources must be a list")

        # Optional: Validate non-empty lists
        basic_actions = permissions.get('basic', [])
        if not basic_actions:
            raise ValidationError("basic actions list cannot be empty")

        resources = permissions.get('resources', [])
        if not resources:
            raise ValidationError("resources list cannot be empty")


# Additional validation utilities that could be added:

class UserRoleValidator:
    """
    Validator for user-role assignment operations.

    This validator ensures that user-role assignments follow system
    constraints and business rules.
    """

    @staticmethod
    def validate_user_role_assignment(user_id: str,
                                     role_codes: List[str],
                                     available_roles: List[str]) -> None:
        """
        Validates that a user can be assigned specific roles.

        Args:
            user_id (str): The user identifier
            role_codes (List[str]): Roles to assign to the user
            available_roles (List[str]): All valid roles in the system

        Raises:
            ValidationError: If assignment is invalid

        Example:
            >>> available = ['admin', 'editor', 'viewer']
            >>> UserRoleValidator.validate_user_role_assignment(
            ...     'user123',
            ...     ['admin', 'editor'],
            ...     available
            ... )
        """
        if not role_codes:
            raise ValidationError("Must assign at least one role")

        for role_code in role_codes:
            if role_code not in available_roles:
                raise ValidationError(f"Role '{role_code}' does not exist")


class PermissionSetValidator:
    """
    Validator for permission set operations.
    """

    @staticmethod
    def validate_permission_set(permissions: List[str],
                               all_permissions: List[str]) -> None:
        """
        Validates that all permissions in a set are valid.

        Args:
            permissions (List[str]): Permission set to validate
            all_permissions (List[str]): All valid permissions

        Raises:
            ValidationError: If any permission is invalid
        """
        for perm in permissions:
            if perm not in all_permissions:
                raise ValidationError(f"Permission '{perm}' is not valid")


# Usage examples and demonstration
# if __name__ == "__main__":
#     """
#     Demonstration of RBAC validation functionality.
#
#     This section shows validation scenarios including success cases,
#     failure cases, and edge cases.
#     """
#
#     # Example 1: Role structure validation
#
#     valid_role = {
#         'code': 'admin',
#         'name': 'Administrator',
#         'description': 'System administrator with full access',
#         'category': 'system',
#         'level': 100,
#         'permissions': ['users.*', 'documents.read', 'reports.*'],
#         'inherit_from': ['editor', 'viewer']
#     }
#
#     invalid_roles = [
#         {
#             'code': '123admin',  # Starts with digit - invalid
#             'name': 'Admin',
#             'description': 'Test',
#             'category': 'system',
#             'level': 50,
#             'permissions': [],
#             'inherit_from': []
#         },
#         {
#             'code': 'admin',
#             'name': 'Admin',
#             # Missing description - invalid
#             'category': 'system',
#             'level': 150,  # Out of range - invalid
#             'permissions': [],
#             'inherit_from': []
#         }
#     ]
#
#     # Test valid role
#     try:
#         RoleValidator.validate_role_structure(valid_role)
#         print("   ✓ Valid role passed validation")
#     except ValidationError as e:
#         print(f"   ✗ Valid role failed: {e}")
#
#     # Test invalid roles
#     for i, role in enumerate(invalid_roles, 1):
#         try:
#             RoleValidator.validate_role_structure(role)
#             print(f"   ✗ Invalid role {i} passed (should have failed)")
#         except ValidationError as e:
#             print(f"   ✓ Invalid role {i} correctly failed: {e}")
#
#     # Example 2: Permission format validation
#     test_permissions = [
#         ("users.create", True),
#         ("users.*", True),
#         ("*.create", True),
#         ("*.*", True),
#         ("users", False),  # No dot
#         ("users.create.update", False),  # Multiple dots
#         ("", False),  # Empty
#         ("USERS.CREATE", False),  # Uppercase (depends on normalization)
#     ]
#
#     for perm, should_pass in test_permissions:
#         result = RoleValidator.validate_permission_format(perm)
#         status = "✓" if result == should_pass else "✗"
#         print(f"   {status} '{perm}': expected {should_pass}, got {result}")
#
#     # Example 3: Permission validation with allow lists
#     allowed_resources = ["users", "documents", "reports"]
#     allowed_actions = ["create", "read", "update", "delete"]
#
#     test_cases = [
#         ("users.create", True),    # Valid resource and action
#         ("users.export", False),   # Invalid action
#         ("orders.create", False),  # Invalid resource
#         ("users.*", True),         # Valid wildcard
#         ("*.create", True),        # Valid wildcard
#     ]
#
#     for perm, should_pass in test_cases:
#         result = RoleValidator.validate_permission_format(
#             perm,
#             allowed_resources,
#             allowed_actions
#         )
#         status = "✓" if result == should_pass else "✗"
#         print(f"   {status} '{perm}': expected {should_pass}, got {result}")
#
#     # Example 4: Configuration validation
#     valid_config = {
#         'system': {
#             'roles_directory': './roles',
#             'custom_roles_directory': './custom_roles',
#             'cache_ttl': 300
#         },
#         'permissions': {
#             'basic': ['create', 'read', 'update', 'delete'],
#             'resources': ['users', 'documents', 'reports'],
#             'special': ['manage', 'audit']  # Optional section
#         }
#     }
#
#     invalid_config = {
#         'system': {
#             'roles_directory': './roles'
#             # Missing custom_roles_directory
#         },
#         # Missing permissions section
#     }
#
#     # Test valid config
#     try:
#         ConfigValidator.validate_main_config(valid_config)
#         print("   ✓ Valid configuration passed")
#     except ValidationError as e:
#         print(f"   ✗ Valid config failed: {e}")
#
#     # Test invalid config
#     try:
#         ConfigValidator.validate_main_config(invalid_config)
#         print("   ✗ Invalid configuration passed (should have failed)")
#     except ValidationError as e:
#         print(f"   ✓ Invalid config correctly failed: {e}")
#
#     # Example 5: Integration with exception handling
#     def load_and_validate_role(file_path: str) -> Dict[str, Any]:
#         """Example of validation in a real-world scenario."""
#         from .utils import load_yaml_file
#
#         try:
#             data = load_yaml_file(file_path)
#             role_data = data.get('role', {})
#
#             # Validate role structure
#             RoleValidator.validate_role_structure(role_data)
#
#             # Additional business logic validation
#             if role_data['level'] > 50:
#                 # High-level roles require special handling
#                 print(f"   Note: High-level role detected: {role_data['code']}")
#
#             return role_data
#
#         except ValidationError as e:
#             print(f"   Role validation failed: {e}")
#             # Log, notify admin, or take other action
#             raise
#         except Exception as e:
#             print(f"   Unexpected error: {e}")
#             raise

