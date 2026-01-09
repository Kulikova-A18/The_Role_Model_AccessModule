#!/usr/bin/env python3
"""
Простой тест исправленного модуля RBAC
"""

import sys
import os

# Добавляем текущую директорию в путь Python
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

print("=" * 60)
print("Тест модуля RBAC (без декораторов)")
print("=" * 60)

try:
    # Импортируем напрямую компоненты для отладки
    from rbac.config_loader import ConfigLoader
    from rbac.role_loader import RoleLoader
    from rbac.permission_resolver import PermissionResolver

    print("1. Инициализация компонентов...")
    config_loader = ConfigLoader()
    role_loader = RoleLoader()
    resolver = PermissionResolver()

    print("2. Загрузка конфигурации...")
    config = config_loader.load_main_config()
    print(f"   ✓ Конфигурация: {config['system']['name']} v{config['system']['version']}")

    print("3. Загрузка ролей...")
    roles = role_loader.load_all_roles()
    print(f"   ✓ Загружено ролей: {len(roles)}")
    print(f"   ✓ Доступные роли: {', '.join(sorted(roles.keys()))}")

    print("\n4. Тестирование разрешений:")
    print("-" * 40)

    # Тестируем каждую роль
    test_results = []
    for role_code in ['developer', 'teamlead', 'admin', 'data_scientist']:
        print(f"\nРоль: {role_code}")

        if role_code not in roles:
            print(f"   ✗ Роль не найдена")
            test_results.append((role_code, False, "Роль не найдена"))
            continue

        try:
            permissions = resolver.get_role_permissions(role_code)
            print(f"   ✓ Разрешений: {len(permissions)}")

            # Покажем несколько примеров
            if permissions:
                print(f"   Примеры разрешений:")
                for i, perm in enumerate(permissions[:3]):
                    print(f"     {i+1}. {perm}")
                if len(permissions) > 3:
                    print(f"     ... и еще {len(permissions) - 3} разрешений")

            test_results.append((role_code, True, f"{len(permissions)} разрешений"))

        except Exception as e:
            print(f"   ✗ Ошибка: {e}")
            test_results.append((role_code, False, str(e)))

    print("\n5. Тестирование наследования...")
    print("-" * 40)

    # Проверяем наследование teamlead от developer
    try:
        dev_perms = resolver.get_role_permissions('developer')
        lead_perms = resolver.get_role_permissions('teamlead')

        # Проверяем что teamlead имеет все разрешения developer
        missing = [p for p in dev_perms if p not in lead_perms]
        if missing:
            print(f"   ✗ Teamlead не унаследовал {len(missing)} разрешений от developer")
            print(f"     Первые недостающие: {missing[:3]}")
        else:
            print(f"   ✓ Teamlead унаследовал все {len(dev_perms)} разрешений от developer")

        # Проверяем дополнительные разрешения teamlead
        additional = [p for p in lead_perms if p not in dev_perms]
        print(f"   ✓ Teamlead имеет {len(additional)} дополнительных разрешений")
        if additional:
            print(f"     Примеры: {additional[:3]}")

    except Exception as e:
        print(f"   ✗ Ошибка тестирования наследования: {e}")

    print("\n6. Тестирование wildcard разрешений...")
    print("-" * 40)

    # Проверяем что admin имеет много разрешений (wildcard *.*)
    try:
        admin_perms = resolver.get_role_permissions('admin')
        print(f"   ✓ Admin имеет {len(admin_perms)} разрешений")

        # Проверяем базовые разрешения
        basic_perms = ['user.read', 'user.write', 'code.read', 'code.write']
        for perm in basic_perms:
            if perm in admin_perms:
                print(f"     ✓ Admin имеет: {perm}")
            else:
                print(f"     ✗ Admin не имеет: {perm}")

    except Exception as e:
        print(f"   ✗ Ошибка тестирования admin: {e}")

    print("\n" + "=" * 60)
    print("РЕЗУЛЬТАТЫ ТЕСТИРОВАНИЯ:")
    print("=" * 60)

    for role_code, success, message in test_results:
        status = "✓ УСПЕХ" if success else "✗ ОШИБКА"
        print(f"{status} | Роль: {role_code:15} | {message}")

    print("\n" + "=" * 60)
    print("Тестирование завершено!")
    print("=" * 60)

except Exception as e:
    print(f"\n✗ КРИТИЧЕСКАЯ ОШИБКА: {e}")
    import traceback
    traceback.print_exc()
