"""
RBAC Exception Hierarchy

This module defines a comprehensive exception hierarchy for the RBAC (Role-Based Access Control) system.
Using specific exception types improves error handling, debugging, and provides clear error messages
to both developers and end-users.

Key Principles:
1. Hierarchical structure for catching related exceptions
2. Rich context in error messages for debugging
3. Type safety for specific error handling
4. Clear separation of concerns
"""

from typing import List, Dict, Any

class RBACError(Exception):
    """
    Base exception class for all RBAC-related errors.

    All RBAC exceptions inherit from this class, allowing catching of all
    RBAC errors with a single exception handler.

    Attributes:
        Inherits all Exception attributes (msg, args, etc.)

    Usage:
        >>> try:
        ...     rbac_operation()
        ... except RBACError as e:
        ...     logger.error(f"RBAC error: {e}")
        ...     # Handle all RBAC errors generically
        ...     return {"error": "RBAC system error"}

    Design Pattern:
        Base exception pattern following Python's built-in exception hierarchy.

    Inheritance Hierarchy:
        RBACError
        ├── ConfigError
        ├── RoleNotFoundError
        ├── ValidationError
        ├── PermissionError
        └── CircularDependencyError

    Best Practices:
        1. Always catch specific exceptions when possible
        2. Use RBACError as a catch-all for unexpected RBAC issues
        3. Log RBACError instances with full context
    """
    pass


class ConfigError(RBACError):
    """
    Exception raised for configuration-related errors.

    This exception covers issues with loading, parsing, or validating
    RBAC configuration files and settings.

    Common Scenarios:
        1. Missing configuration files
        2. Invalid YAML/JSON syntax in config files
        3. Required configuration keys not found
        4. Invalid configuration values (e.g., negative timeouts)
        5. Configuration file permission errors

    Attributes:
        Inherits from RBACError

    Example:
        >>> try:
        ...     config = load_config('rbac-config.yaml')
        ... except FileNotFoundError as e:
        ...     raise ConfigError(f"Configuration file not found: {e}")
        ... except yaml.YAMLError as e:
        ...     raise ConfigError(f"Invalid YAML syntax: {e}")

    Usage Pattern:
        >>> def load_configuration():
        ...     if not os.path.exists(config_path):
        ...         raise ConfigError(f"Config file {config_path} does not exist")
        ...     # Additional validation...
        ...     if 'roles' not in config:
        ...         raise ConfigError("Missing required 'roles' section in config")
    """
    pass


class RoleNotFoundError(RBACError):
    """
    Exception raised when a requested role cannot be found.

    This exception provides context about which role was missing,
    aiding in debugging and user-facing error messages.

    Attributes:
        role_code (str): The code/identifier of the missing role

    Example:
        >>> try:
        ...     role = get_role('admin')
        ... except RoleNotFoundError as e:
        ...     logger.warning(f"Attempted to access non-existent role: {e.role_code}")
        ...     # Create default role or return 404
        ...     return {"error": f"Role '{e.role_code}' does not exist"}, 404

    Initialization Parameters:
        role_code (str): Unique identifier of the role that wasn't found.
                        This should match the role's code/name in the system.

    Best Practices:
        1. Use role codes consistently throughout the system
        2. Validate role existence early in request processing
        3. Consider role case-sensitivity in error messages

    Related Operations:
        - Role lookup by code
        - Role inheritance resolution
        - Role permission calculations
    """

    def __init__(self, role_code: str):
        """
        Initialize a RoleNotFoundError with specific role context.

        Args:
            role_code (str): The identifier of the role that was not found.
                           This value is stored for programmatic access
                           and included in the error message.

        Note:
            The role_code is stored as an instance attribute for debugging
            and programmatic error handling, not just for display.

        Example:
            >>> try:
            ...     assign_role(user_id='user123', role_code='super_admin')
            ... except RoleNotFoundError as e:
            ...     # Log the missing role for monitoring
            ...     metrics.increment('role_not_found', tags={'role': e.role_code})
            ...     # Suggest similar roles if available
            ...     suggestions = find_similar_roles(e.role_code)
        """
        self.role_code = role_code
        super().__init__(f"Role '{role_code}' not found")


class ValidationError(RBACError):
    """
    Exception raised when data validation fails in the RBAC system.

    This exception covers a wide range of validation failures,
    from role definitions to permission assignments and user-role mappings.

    Common Validation Scenarios:
        1. Invalid permission format (e.g., "resource.action")
        2. Role definition schema violations
        3. Invalid inheritance relationships
        4. Duplicate role codes
        5. Invalid permission references
        6. Business rule violations

    Attributes:
        Inherits from RBACError

    Example:
        >>> def validate_role_definition(role_data):
        ...     if not role_data.get('code'):
        ...         raise ValidationError("Role definition missing 'code' field")
        ...     if not re.match(r'^[a-z_]+$', role_data['code']):
        ...         raise ValidationError(
        ...             f"Role code '{role_data['code']}' must contain only lowercase letters and underscores"
        ...         )
        ...     # Additional validations...

    Design Considerations:
        1. Can be subclassed for specific validation errors (e.g., SchemaValidationError)
        2. Should include specific field information when possible
        3. Messages should be actionable for developers

    Usage in Validators:
        >>> class RoleValidator:
        ...     def validate(self, role_data):
        ...         errors = []
        ...         if not self._is_valid_code(role_data['code']):
        ...             errors.append("Invalid role code format")
        ...         if not self._has_valid_permissions(role_data['permissions']):
        ...             errors.append("Invalid permission format")
        ...         if errors:
        ...             raise ValidationError(f"Role validation failed: {', '.join(errors)}")
    """
    pass


class PermissionError(RBACError):
    """
    Exception raised for permission-related errors.

    This exception covers issues specific to permission operations,
    distinct from general authorization failures (which might use different exceptions).

    Common Scenarios:
        1. Invalid permission string format
        2. Attempt to grant non-existent permissions
        3. Permission conflicts or overlaps
        4. Maximum permission limit exceeded
        5. Invalid permission inheritance

    Attributes:
        Inherits from RBACError

    Example:
        >>> def assign_permission(role, permission):
        ...     if not is_valid_permission_format(permission):
        ...         raise PermissionError(
        ...             f"Invalid permission format: '{permission}'. "
        ...             "Expected format: 'resource.action'"
        ...         )
        ...     if permission not in ALL_AVAILABLE_PERMISSIONS:
        ...         raise PermissionError(
        ...             f"Unknown permission: '{permission}'. "
        ...             f"Available permissions: {ALL_AVAILABLE_PERMISSIONS[:5]}..."
        ...         )
        ...     # Assign permission...

    Difference from Authorization Errors:
        PermissionError: Issues with permission definitions and assignments
        AuthorizationError: User lacks permission for specific operation
        (AuthorizationError might be in a different module)

    Best Practices:
        1. Include the problematic permission in error messages
        2. Suggest valid alternatives when possible
        3. Log permission errors for security auditing
    """
    pass


class CircularDependencyError(RBACError):
    """
    Exception raised when circular dependencies are detected in role inheritance.

    Circular dependencies create infinite loops in permission resolution
    and must be prevented for system stability.

    Example Circular Dependency:
        Role A inherits from Role B
        Role B inherits from Role C
        Role C inherits from Role A  # Creates a cycle: A → B → C → A

    Attributes:
        role_code (str): The role where the cycle was detected
        path (List[str]): The inheritance path that creates the cycle

    Visualization:
        Cycle detected: 'editor' -> 'moderator' -> 'admin' -> 'editor'

    Example:
        >>> try:
        ...     validate_role_hierarchy(roles)
        ... except CircularDependencyError as e:
        ...     logger.critical(f"Circular dependency detected: {e.path}")
        ...     # Send alert to administrators
        ...     send_alert(f"RBAC hierarchy corruption: {e.role_code}")
        ...     # Disable affected roles until fixed
        ...     disable_roles_in_cycle(e.path)
    """

    def __init__(self, role_code: str, path: List[str]):
        """
        Initialize a CircularDependencyError with cycle details.

        Args:
            role_code (str): The role where the circular dependency was detected.
                           This is typically the role that appears twice in the
                           inheritance chain.
            path (List[str]): The sequence of roles that form the circular path.
                            The list should start and end with the same role
                            to clearly show the cycle.

        Note:
            The path should be constructed by the dependency detector to
            clearly illustrate the cycle. For example:
            ['admin', 'editor', 'moderator', 'admin']

        Example:
            >>> # Detecting a cycle during role loading
            >>> def check_for_cycles(role_code, visited=None):
            ...     if visited is None:
            ...         visited = []
            ...     if role_code in visited:
            ...         # Found a cycle!
            ...         cycle_path = visited + [role_code]
            ...         raise CircularDependencyError(role_code, cycle_path)
            ...     visited.append(role_code)
            ...     # Check parent roles recursively...

        Visualization Help:
            The error message formats the path with arrows for clarity:
            'admin -> editor -> moderator -> admin'
        """
        self.role_code = role_code
        self.path = path
        formatted_path = ' -> '.join(path)
        super().__init__(f"Circular dependency detected for role '{role_code}': {formatted_path}")


# Utility functions for working with RBAC exceptions
def create_error_response(error: RBACError) -> Dict[str, Any]:
    """
    Converts an RBAC exception into a standardized API error response.

    Args:
        error (RBACError): The exception to convert

    Returns:
        Dict[str, Any]: Standardized error response with:
            - error_type: The exception class name
            - message: Human-readable error message
            - details: Additional context if available
            - timestamp: When the error occurred

    Example:
        >>> try:
        ...     result = rbac_check(user, 'document.write')
        ... except RoleNotFoundError as e:
        ...     return create_error_response(e)
        >>> # Returns:
        >>> # {
        >>> #     "error_type": "RoleNotFoundError",
        >>> #     "message": "Role 'admin' not found",
        >>> #     "details": {"role_code": "admin"},
        >>> #     "timestamp": "2024-01-15T10:30:00Z"
        >>> # }
    """
    import datetime

    response = {
        "error_type": error.__class__.__name__,
        "message": str(error),
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z"
    }

    # Add specific details for certain exception types
    if isinstance(error, RoleNotFoundError):
        response["details"] = {"role_code": error.role_code}
    elif isinstance(error, CircularDependencyError):
        response["details"] = {
            "role_code": error.role_code,
            "dependency_path": error.path
        }

    return response


def is_configuration_error(error: Exception) -> bool:
    """
    Determines if an exception is related to configuration issues.

    Args:
        error (Exception): The exception to check

    Returns:
        bool: True if the error is a configuration-related RBAC error

    Usage:
        >>> try:
        ...     initialize_rbac_system()
        ... except Exception as e:
        ...     if is_configuration_error(e):
        ...         logger.error("RBAC configuration issue - check config files")
        ...         exit(1)  # Fail fast on config errors
        ...     else:
        ...         logger.error("RBAC runtime error")
        ...         # Attempt recovery...
    """
    return isinstance(error, ConfigError)
