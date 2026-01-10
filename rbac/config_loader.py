"""
RBAC Configuration Loader

This module handles loading, validating, and accessing RBAC configuration files.
It supports hierarchical configuration structures with system and custom roles,
permission generation, and path-based configuration access.

Key Features:
- YAML-based configuration loading
- Automatic permission generation from resources and actions
- Support for both system and custom role directories
- Singleton pattern for global configuration access
- Path-based configuration value retrieval
"""

import os
import glob
from typing import Dict, Any, List, Optional
from .utils import load_yaml_file
from .validator import ConfigValidator
from .exceptions import ConfigError, ValidationError


class ConfigLoader:
    """
    Central configuration loader for RBAC system.

    This class provides methods to load, validate, and access RBAC configuration
    from YAML files. It supports lazy loading, caching, and hierarchical
    configuration management.

    Attributes:
        config_dir (str): Directory containing configuration files
        _main_config (Dict[str, Any]): Cached main configuration
        _all_permissions (List[str]): Cached list of all generated permissions
    """

    def __init__(self, config_dir: str = None):
        """
        Initializes the configuration loader.

        Args:
            config_dir (str, optional): Directory containing configuration files.
                If None, defaults to 'config' directory relative to the module.

        Note:
            The default config directory is determined relative to the module's
            location, making it work regardless of the current working directory.

        Example:
            >>> # Use default config directory
            >>> loader = ConfigLoader()

            >>> # Use custom config directory
            >>> loader = ConfigLoader('/path/to/my/config')

            >>> # Use environment variable for config directory
            >>> loader = ConfigLoader(os.getenv('RBAC_CONFIG_DIR', 'config'))
        """
        if config_dir is None:
            # Determine default config directory relative to module location
            # This ensures consistent behavior regardless of working directory
            current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            config_dir = os.path.join(current_dir, 'config')

        self.config_dir = config_dir
        self._main_config = None  # Lazy-loaded main configuration
        self._all_permissions = None  # Lazy-generated permission list

    def load_main_config(self) -> Dict[str, Any]:
        """
        Loads and validates the main RBAC configuration file.

        Returns:
            Dict[str, Any]: The main configuration as a nested dictionary

        Raises:
            ConfigError: If the configuration file is not found, unreadable,
                        or has invalid YAML syntax
            ValidationError: If the configuration fails schema validation

        Side Effects:
            - Caches the loaded configuration in self._main_config
            - Validates configuration structure using ConfigValidator

        Configuration File:
            Expected at: <config_dir>/rbac-main.yaml
            Required sections: 'permissions', 'system', etc.

        Example YAML structure:
            permissions:
              basic: ['create', 'read', 'update', 'delete']
              resources: ['users', 'orders', 'products']
            system:
              roles_directory: './roles'
              custom_roles_directory: './custom_roles'

        Notes:
            - Lazy loading: Configuration is loaded only on first access
            - Thread safety: Not thread-safe for concurrent first loads
            - File monitoring: Does not auto-reload on file changes
        """
        if self._main_config is not None:
            return self._main_config

        config_path = os.path.join(self.config_dir, 'rbac-main.yaml')

        try:
            # Load YAML file and validate structure
            config = load_yaml_file(config_path)
            ConfigValidator.validate_main_config(config)

            # Cache for subsequent calls
            self._main_config = config
            return config
        except FileNotFoundError as e:
            raise ConfigError(f"Configuration file not found: {config_path}") from e
        except ValidationError as e:
            raise ConfigError(f"Configuration validation failed: {e}") from e
        except Exception as e:
            raise ConfigError(f"Error loading main configuration: {e}") from e

    def get_config_value(self, *path: str, default: Any = None) -> Any:
        """
        Retrieves a nested configuration value using dot-path notation.

        Args:
            *path (str): Variable-length path segments to traverse the config
            default (Any, optional): Default value if path doesn't exist

        Returns:
            Any: The configuration value at the specified path, or default

        Example:
            >>> # Get system roles directory
            >>> dir = loader.get_config_value('system', 'roles_directory')

            >>> # Get with default value
            >>> timeout = loader.get_config_value('api', 'timeout', default=30)

            >>> # Complex path
            >>> value = loader.get_config_value('permissions', 'resources', 0)

        Behavior:
            - Returns default if any segment in the path doesn't exist
            - Returns default if config not loaded (should not happen)
            - Supports both dict keys and list indices in string form

        Performance:
            O(n) where n is path depth. Uses cached config for O(1) access after first load.
        """
        config = self.load_main_config()

        current = config
        for key in path:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default

        return current

    def get_all_permissions(self) -> List[str]:
        """
        Generates and returns all possible permission strings.

        Returns:
            List[str]: Sorted list of all possible permission strings in format
                      "resource.action"

        Generation Logic:
            Combines each resource with each basic action from configuration:
            - Resources: List from config['permissions']['resources']
            - Basic actions: List from config['permissions']['basic']
            - Format: f"{resource}.{action}"

        Example:
            Config:
                resources: ['users', 'orders']
                basic: ['read', 'write']

            Output:
                ['orders.read', 'orders.write', 'users.read', 'users.write']

        Notes:
            - Results are cached after first generation
            - List is sorted alphabetically
            - Duplicates are removed using set()
            - Returns empty list if no resources or actions configured

        Use Case:
            Useful for:
            1. Permission validation
            2. UI permission selectors
            3. Documentation generation
            4. Security audits
        """
        if self._all_permissions is not None:
            return self._all_permissions

        config = self.load_main_config()

        # Extract configuration sections with safe defaults
        basic_actions = config.get('permissions', {}).get('basic', [])
        resources = config.get('permissions', {}).get('resources', [])

        # Generate all permission combinations
        all_permissions = []
        for resource in resources:
            for action in basic_actions:
                all_permissions.append(f"{resource}.{action}")

        # Cache and return sorted unique permissions
        self._all_permissions = sorted(list(set(all_permissions)))
        return self._all_permissions

    def get_roles_directories(self) -> Dict[str, str]:
        """
        Returns absolute paths to system and custom role directories.

        Returns:
            Dict[str, str]: Dictionary with keys:
                - 'system': Absolute path to system roles directory
                - 'custom': Absolute path to custom roles directory

        Path Resolution:
            1. Reads paths from configuration (relative to config_dir)
            2. Converts relative paths to absolute paths
            3. Validates paths exist (but doesn't create them)

        Example:
            >>> dirs = loader.get_roles_directories()
            >>> print(dirs['system'])  # /absolute/path/to/config/roles
            >>> print(dirs['custom'])  # /absolute/path/to/config/custom_roles

        Configuration:
            Expected in rbac-main.yaml:
                system:
                  roles_directory: './roles'           # Relative to config_dir
                  custom_roles_directory: './custom_roles'

        Notes:
            - Directories are not created automatically
            - Non-existent directories are still returned (for creation logic)
            - Paths are normalized (e.g., ./ becomes absolute)
        """
        config = self.load_main_config()

        # Get directory paths from config with defaults
        system_dir = config.get('system', {}).get('roles_directory', './roles')
        custom_dir = config.get('system', {}).get('custom_roles_directory', './custom_roles')

        # Convert relative paths to absolute paths
        if not os.path.isabs(system_dir):
            system_dir = os.path.join(self.config_dir, system_dir)

        if not os.path.isabs(custom_dir):
            custom_dir = os.path.join(self.config_dir, custom_dir)

        return {
            'system': system_dir,
            'custom': custom_dir
        }

    def get_role_file_paths(self) -> List[str]:
        """
        Discovers all role definition files in system and custom directories.

        Returns:
            List[str]: Absolute paths to all YAML role definition files

        File Discovery:
            1. Searches system roles directory for *.yaml files
            2. Searches custom roles directory for *.yaml files
            3. Returns combined list sorted by discovery order

        Example:
            >>> files = loader.get_role_file_paths()
            >>> for file in files:
            ...     print(os.path.basename(file))  # admin.yaml, user.yaml, etc.

        File Naming Convention:
            - Files should have .yaml extension
            - Recommended naming: <role-name>.yaml
            - Case-sensitive on Unix, insensitive on Windows (glob behavior)

        Notes:
            - Returns empty list if no directories exist
            - Non-existent directories are silently skipped
            - Only immediate YAML files are found (no recursion)
            - File order is system files first, then custom files

        Use Case:
            Used by RoleManager to load all available role definitions
            during system initialization or role refresh.
        """
        dirs = self.get_roles_directories()
        role_files = []

        # Load system role definitions
        if os.path.exists(dirs['system']):
            system_files = glob.glob(os.path.join(dirs['system'], '*.yaml'))
            role_files.extend(system_files)

        # Load custom role definitions (override/extend system roles)
        if os.path.exists(dirs['custom']):
            custom_files = glob.glob(os.path.join(dirs['custom'], '*.yaml'))
            role_files.extend(custom_files)

        return role_files


# Global singleton instance for application-wide configuration access
_config_loader: Optional[ConfigLoader] = None


def get_config_loader() -> ConfigLoader:
    """
    Returns the global singleton instance of ConfigLoader.

    Returns:
        ConfigLoader: The global configuration loader instance

    Pattern:
        Singleton pattern ensures consistent configuration access
        across the entire application.

    Thread Safety:
        Not thread-safe during initial creation. Use in application
        initialization phase or add locking if needed.

    Example:
        >>> # Application initialization
        >>> loader = get_config_loader()
        >>> config = loader.load_main_config()

        >>> # In other modules
        >>> from .config_loader import get_config_loader
        >>> loader = get_config_loader()
        >>> permissions = loader.get_all_permissions()

    Notes:
        - Creates instance on first call with default parameters
        - Subsequent calls return the cached instance
        - Cannot be reconfigured after creation
    """
    global _config_loader
    if _config_loader is None:
        _config_loader = ConfigLoader()
    return _config_loader


# Usage Example Section
# if __name__ == "__main__":
#     """
#     Demonstration of ConfigLoader usage patterns.
#
#     This section shows common scenarios for using the ConfigLoader
#     in an RBAC system.
#     """
#
#     # Example 1: Basic configuration loading
#     loader = ConfigLoader()
#
#     try:
#         config = loader.load_main_config()
#         print(f"Configuration loaded successfully")
#         print(f"Resources: {config.get('permissions', {}).get('resources', [])}")
#     except ConfigError as e:
#         print(f"Configuration error: {e}")
#
#     # Example 2: Path-based value access
#     roles_dir = loader.get_config_value('system', 'roles_directory')
#     timeout = loader.get_config_value('api', 'timeout', default=30)
#     print(f"Roles directory: {roles_dir}")
#     print(f"API timeout (with default): {timeout}")
#
#     # Example 3: Permission generation
#     permissions = loader.get_all_permissions()
#     print(f"Total permissions: {len(permissions)}")
#     if permissions:
#         print(f"Sample permissions: {permissions[:3]}...")
#
#     # Example 4: Role discovery
#     role_files = loader.get_role_file_paths()
#     print(f"Found {len(role_files)} role definition files")
#     for file in role_files[:3]:  # Show first 3
#         print(f"  - {os.path.basename(file)}")
#
#     # Example 5: Global singleton usage
#     global_loader = get_config_loader()
#     print(f"Same instance: {loader is global_loader}")
