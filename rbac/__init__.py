"""
Модуль RBAC - Управление доступом на основе ролей
"""

import os
import sys
from typing import List

# Добавляем путь к модулю
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from .exceptions import (
    RBACError,
    ConfigError,
    RoleNotFoundError,
    ValidationError,
    PermissionError,
    CircularDependencyError
)

__version__ = "2.1.0"
__all__ = [
    'get_role_permissions',
    'RBACError',
    'ConfigError',
    'RoleNotFoundError',
    'ValidationError',
    'PermissionError',
    'CircularDependencyError'
]

# Инициализируем разрешитель
try:
    from .permission_resolver import get_permission_resolver
    _permission_resolver_instance = get_permission_resolver()
except Exception as e:
    _permission_resolver_instance = None
    print(f"Предупреждение: Не удалось инициализировать разрешитель разрешений: {e}")

def get_role_permissions(role_code: str) -> List[str]:
    """
    Получает все разрешения для указанной роли

    Это ЕДИНСТВЕННАЯ публичная функция модуля

    Args:
        role_code: Код роли (например, 'developer', 'admin', 'data_scientist')

    Returns:
        Список всех разрешений роли (включая унаследованные)

    Raises:
        RoleNotFoundError: Если роль с указанным кодом не найдена
        RBACError: При других ошибках работы системы RBAC
    """
    if _permission_resolver_instance is None:
        raise RBACError("Модуль RBAC не инициализирован")

    try:
        return _permission_resolver_instance.get_role_permissions(role_code)
    except RoleNotFoundError:
        # Пробрасываем как есть
        raise
    except Exception as e:
        # Обертываем другие исключения в RBACError
        raise RBACError(f"Ошибка получения разрешений для роли '{role_code}': {e}")

# Вспомогательные внутренние функции (не публичные)
def _get_all_role_codes() -> List[str]:
    """Внутренняя функция: получает все коды ролей"""
    from .role_loader import get_role_loader
    return get_role_loader().get_all_role_codes()

def _check_permission(role_code: str, permission: str) -> bool:
    """Внутренняя функция: проверяет наличие разрешения у роли"""
    from .permission_resolver import get_permission_resolver
    resolver = get_permission_resolver()
    return resolver.check_permission(role_code, permission)

def _clear_caches() -> None:
    """Внутренняя функция: очищает кэши"""
    from .role_loader import get_role_loader
    from .permission_resolver import get_permission_resolver

    # Пересоздаем экземпляры для очистки кэшей
    global _permission_resolver_instance
    _permission_resolver_instance = None

    # Очищаем другие кэши если нужно
    try:
        from .cache import clear_cache
        clear_cache()
    except ImportError:
        pass
