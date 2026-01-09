"""
Разрешитель разрешений ролей
"""

from typing import List, Set
from .utils import expand_wildcard_permissions, normalize_permission
from .role_loader import get_role_loader
from .config_loader import get_config_loader
from .exceptions import RoleNotFoundError

class PermissionResolver:
    """Разрешитель разрешений ролей"""

    def __init__(self):
        """Инициализирует разрешитель разрешений"""
        self.role_loader = get_role_loader()
        self.config_loader = get_config_loader()
        # Простой кэш для разрешений
        self._permissions_cache = {}
        self._check_permission_cache = {}

    def get_role_permissions(self, role_code: str) -> List[str]:
        """
        Получает все разрешения для роли (включая унаследованные)

        Args:
            role_code: Код роли

        Returns:
            Список всех разрешений роли

        Raises:
            RoleNotFoundError: Если роль не найдена
        """
        # Проверяем кэш
        if role_code in self._permissions_cache:
            return self._permissions_cache[role_code]

        # Получаем данные роли
        role_data = self.role_loader.get_role_data(role_code)

        # Получаем все унаследованные роли
        inherited_roles = self.role_loader.get_inherited_roles(role_code)

        # Собираем все разрешения
        all_permissions = self._collect_all_permissions(role_data, inherited_roles)

        # Расширяем wildcard разрешения
        all_possible_permissions = self.config_loader.get_all_permissions()
        expanded_permissions = expand_wildcard_permissions(
            all_permissions,
            all_possible_permissions
        )

        # Нормализуем и сортируем
        normalized_permissions = sorted([
            normalize_permission(perm) for perm in expanded_permissions
        ])

        # Кэшируем
        self._permissions_cache[role_code] = normalized_permissions

        return normalized_permissions

    def _collect_all_permissions(self,
                                role_data: dict,
                                inherited_roles: List[str]) -> Set[str]:
        """
        Собирает все разрешения роли и унаследованные

        Args:
            role_data: Данные текущей роли
            inherited_roles: Список унаследованных ролей

        Returns:
            Множество всех разрешений
        """
        permissions = set()

        # Добавляем разрешения текущей роли
        role_permissions = role_data.get('permissions', [])
        permissions.update(role_permissions)

        # Добавляем разрешения унаследованных ролей
        for parent_role_code in inherited_roles:
            try:
                parent_data = self.role_loader.get_role_data(parent_role_code)
                parent_permissions = parent_data.get('permissions', [])
                permissions.update(parent_permissions)
            except RoleNotFoundError:
                # Пропускаем несуществующие роли (должно быть отловлено при валидации)
                continue

        return permissions

    def check_permission(self, role_code: str, permission: str) -> bool:
        """
        Проверяет наличие конкретного разрешения у роли

        Args:
            role_code: Код роли
            permission: Проверяемое разрешение

        Returns:
            True если разрешение есть у роли

        Raises:
            RoleNotFoundError: Если роль не найдена
        """
        # Ключ для кэша
        cache_key = f"{role_code}:{permission}"

        if cache_key in self._check_permission_cache:
            return self._check_permission_cache[cache_key]

        # Получаем все разрешения роли
        role_permissions = self.get_role_permissions(role_code)

        # Проверяем наличие разрешения
        normalized_permission = normalize_permission(permission)
        has_permission = normalized_permission in role_permissions

        # Кэшируем результат
        self._check_permission_cache[cache_key] = has_permission

        return has_permission

# Глобальный экземпляр разрешителя разрешений
_permission_resolver = None

def get_permission_resolver():
    """
    Возвращает глобальный экземпляр разрешителя разрешений

    Returns:
        Экземпляр PermissionResolver
    """
    global _permission_resolver
    if _permission_resolver is None:
        _permission_resolver = PermissionResolver()
    return _permission_resolver
