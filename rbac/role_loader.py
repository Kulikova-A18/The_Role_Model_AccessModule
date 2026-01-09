"""
Загрузчик ролей RBAC
"""

import os
from typing import Dict, Any, List, Optional
from .utils import load_yaml_file, resolve_inheritance
from .validator import RoleValidator
from .exceptions import RoleNotFoundError, ValidationError, CircularDependencyError
from .config_loader import get_config_loader

class RoleLoader:
    """Загрузчик ролей"""

    def __init__(self):
        """Инициализирует загрузчик ролей"""
        self.config_loader = get_config_loader()
        self._roles_data = None
        # Простой кэш для данных ролей
        self._role_data_cache = {}
        self._inherited_roles_cache = {}

    def load_all_roles(self) -> Dict[str, Dict]:
        """
        Загружает все роли из всех файлов

        Returns:
            Словарь всех ролей {код_роли: данные_роли}

        Raises:
            ValidationError: Если обнаружены ошибки в данных ролей
        """
        if self._roles_data is not None:
            return self._roles_data

        role_files = self.config_loader.get_role_file_paths()
        all_roles = {}

        for file_path in role_files:
            try:
                role_data = load_yaml_file(file_path)

                # Проверяем структуру файла
                if 'role' not in role_data:
                    print(f"Предупреждение: файл {file_path} не содержит секции 'role', пропускаем")
                    continue

                role_info = role_data['role']

                # Валидируем структуру роли
                RoleValidator.validate_role_structure(role_info)

                role_code = role_info['code']

                # Проверяем уникальность кода роли
                if role_code in all_roles:
                    print(f"Предупреждение: роль '{role_code}' уже загружена, перезаписываем")

                all_roles[role_code] = role_info

            except Exception as e:
                print(f"Ошибка загрузки роли из файла {file_path}: {e}")
                # Продолжаем загрузку других ролей

        # Проверяем наследование после загрузки всех ролей
        self._validate_inheritance(all_roles)

        self._roles_data = all_roles
        return all_roles

    def _validate_inheritance(self, roles_data: Dict[str, Dict]) -> None:
        """
        Валидирует наследование ролей

        Args:
            roles_data: Данные всех ролей

        Raises:
            ValidationError: При обнаружении проблем с наследованием
        """
        for role_code, role_data in roles_data.items():
            inherit_from = role_data.get('inherit_from', [])

            for parent_role in inherit_from:
                if parent_role not in roles_data:
                    raise ValidationError(
                        f"Роль '{role_code}' наследует от несуществующей роли '{parent_role}'"
                    )

                # Проверяем на циклические зависимости
                try:
                    resolve_inheritance(role_code, roles_data)
                except CircularDependencyError as e:
                    raise ValidationError(f"Циклическая зависимость в наследовании: {e}")

    def get_role_data(self, role_code: str) -> Dict[str, Any]:
        """
        Получает данные роли по коду

        Args:
            role_code: Код роли

        Returns:
            Данные роли

        Raises:
            RoleNotFoundError: Если роль не найдена
        """
        # Проверяем кэш
        if role_code in self._role_data_cache:
            return self._role_data_cache[role_code]

        all_roles = self.load_all_roles()

        if role_code not in all_roles:
            raise RoleNotFoundError(role_code)

        role_data = all_roles[role_code]

        # Кэшируем
        self._role_data_cache[role_code] = role_data

        return role_data

    def get_inherited_roles(self, role_code: str) -> List[str]:
        """
        Получает список всех унаследованных ролей

        Args:
            role_code: Код роли

        Returns:
            Список кодов унаследованных ролей
        """
        # Проверяем кэш
        if role_code in self._inherited_roles_cache:
            return self._inherited_roles_cache[role_code]

        all_roles = self.load_all_roles()

        if role_code not in all_roles:
            raise RoleNotFoundError(role_code)

        try:
            inherited = resolve_inheritance(role_code, all_roles)
            # Кэшируем
            self._inherited_roles_cache[role_code] = inherited
            return inherited
        except CircularDependencyError as e:
            raise

    def role_exists(self, role_code: str) -> bool:
        """
        Проверяет существование роли

        Args:
            role_code: Код роли

        Returns:
            True если роль существует
        """
        try:
            all_roles = self.load_all_roles()
            return role_code in all_roles
        except Exception:
            return False

    def get_all_role_codes(self) -> List[str]:
        """
        Возвращает коды всех доступных ролей

        Returns:
            Список кодов ролей
        """
        all_roles = self.load_all_roles()
        return sorted(list(all_roles.keys()))

# Глобальный экземпляр загрузчика ролей
_role_loader: Optional[RoleLoader] = None

def get_role_loader() -> RoleLoader:
    """
    Возвращает глобальный экземпляр загрузчика ролей

    Returns:
        Экземпляр RoleLoader
    """
    global _role_loader
    if _role_loader is None:
        _role_loader = RoleLoader()
    return _role_loader
