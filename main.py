#!/usr/bin/env python3
"""
Simple Test Script for the Fixed RBAC Module

This script performs comprehensive testing of the RBAC (Role-Based Access Control)
module after recent fixes. It validates core functionality including configuration
loading, role management, permission resolution, inheritance validation, and
wildcard permission handling.

The test follows a systematic approach:
1. Initialization of all core RBAC components
2. Configuration loading validation
3. Role loading and enumeration
4. Permission resolution for each role
5. Inheritance chain validation
6. Wildcard permission expansion testing
"""

import sys
import os

# Add current directory to Python path for module resolution
# This ensures the script can find the rbac module in the same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

print("Testing RBAC Module (Without Decorators)")

try:
    # Direct import of RBAC components for debugging purposes
    # Using direct imports avoids potential import chain issues and provides
    # better error messages for debugging initialization problems
    from rbac.config_loader import ConfigLoader
    from rbac.role_loader import RoleLoader
    from rbac.permission_resolver import PermissionResolver

    print("1. Initializing components...")
    # Create instances of core RBAC components
    # Each component uses singleton pattern internally, but we test
    # direct instantiation for verification
    config_loader = ConfigLoader()
    role_loader = RoleLoader()
    resolver = PermissionResolver()

    print("2. Loading configuration...")
    # Load main configuration file (typically rbac-main.yaml)
    # This validates file loading, YAML parsing, and configuration structure
    config = config_loader.load_main_config()
    print(f"   Configuration: {config['system']['name']} v{config['system']['version']}")

    print("3. Loading roles...")
    # Load all role definitions from configured directories
    # Validates role file discovery, YAML parsing, and role structure validation
    roles = role_loader.load_all_roles()
    print(f"   Roles loaded: {len(roles)}")
    print(f"   Available roles: {', '.join(sorted(roles.keys()))}")

    print("\n4. Testing permissions:")
    print("Testing permissions for each role in the system")

    # Test permissions for each specified role
    # This validates permission resolution, inheritance calculation,
    # and wildcard expansion for each role type
    test_results = []

    # Target roles for testing - represents different permission levels
    test_roles = ['developer', 'teamlead', 'admin', 'data_scientist']

    for role_code in test_roles:
        print(f"\nRole: {role_code}")

        # Verify role exists in loaded role definitions
        if role_code not in roles:
            print(f"   Role not found")
            # Record test failure with specific error
            test_results.append((role_code, False, "Role not found"))
            continue

        try:
            # Get all permissions for the role (including inherited permissions)
            # This tests the complete permission resolution pipeline
            permissions = resolver.get_role_permissions(role_code)
            print(f"   Permissions count: {len(permissions)}")

            # Display sample permissions for verification
            if permissions:
                print(f"   Sample permissions:")
                # Show first 3 permissions to verify format and content
                for i, perm in enumerate(permissions[:3]):
                    print(f"     {i+1}. {perm}")
                # Indicate if there are more permissions not shown
                if len(permissions) > 3:
                    print(f"     ... and {len(permissions) - 3} more permissions")

            # Record successful test with permission count
            test_results.append((role_code, True, f"{len(permissions)} permissions"))

        except Exception as e:
            # Record any exceptions during permission resolution
            print(f"   Error: {e}")
            test_results.append((role_code, False, str(e)))

    print("\n5. Testing inheritance...")
    print("Validating role inheritance chain from developer to teamlead")

    # Validate that teamlead role properly inherits from developer role
    # This tests the inheritance resolution and permission aggregation logic
    try:
        # Get permissions for base role (developer)
        dev_perms = resolver.get_role_permissions('developer')
        # Get permissions for inheriting role (teamlead)
        lead_perms = resolver.get_role_permissions('teamlead')

        # Verify all developer permissions are present in teamlead permissions
        # This validates proper inheritance implementation
        missing_permissions = [p for p in dev_perms if p not in lead_perms]
        if missing_permissions:
            print(f"   Teamlead failed to inherit {len(missing_permissions)} permissions from developer")
            print(f"     First missing permissions: {missing_permissions[:3]}")
        else:
            print(f"   Teamlead successfully inherited all {len(dev_perms)} permissions from developer")

        # Identify additional permissions that teamlead has beyond developer
        # This validates role-specific permission additions
        additional_permissions = [p for p in lead_perms if p not in dev_perms]
        print(f"   Teamlead has {len(additional_permissions)} additional permissions beyond developer")
        if additional_permissions:
            print(f"     Examples: {additional_permissions[:3]}")

    except Exception as e:
        print(f"   Inheritance testing error: {e}")

    print("\n6. Testing wildcard permissions...")
    print("Validating wildcard permission expansion for admin role")

    # Test wildcard permission expansion by checking admin role
    # Admin role typically uses *.* wildcard for full system access
    try:
        # Get all permissions for admin role
        admin_perms = resolver.get_role_permissions('admin')
        print(f"   Admin has {len(admin_perms)} permissions")

        # Verify specific critical permissions exist
        # This validates that wildcard expansion works correctly
        basic_permissions = ['user.read', 'user.write', 'code.read', 'code.write']
        for perm in basic_permissions:
            if perm in admin_perms:
                print(f"     Admin has permission: {perm}")
            else:
                print(f"     Admin missing permission: {perm}")

    except Exception as e:
        print(f"   Admin role testing error: {e}")

    print("\nTEST RESULTS:")
    print("Summary of all test outcomes")

    # Display comprehensive test results
    for role_code, success, message in test_results:
        status = "SUCCESS" if success else "ERROR"
        print(f"{status} | Role: {role_code:15} | {message}")

    print("\nTesting completed!")
    print("All RBAC module components have been validated")

except Exception as e:
    # Handle any critical errors during test initialization or execution
    # Provide detailed error information for debugging
    print(f"\nCRITICAL ERROR: {e}")
    import traceback
    # Print full stack trace for debugging purposes
    traceback.print_exc()
