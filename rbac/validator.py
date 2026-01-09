"""
Валидация данных RBAC
"""

import re
from typing import Dict, Any, List
from .exceptions import ValidationError

class RoleValidator:
    """Валидатор ролей"""

    ROLE_CODE_PATTERN = re.compile(r'^[a-z][a-z0-9_]*$')

    @staticmethod
    def validate_role_structure(role_data: Dict[str, Any]) -> None:
        """
        Валидирует структуру данных роли

        Args:
            role_data: Данные роли

        Raises:
            ValidationError: Если данные невалидны
        """
        # Проверяем обязательные поля
        required_fields = ['code', 'name', 'description', 'category', 'level']
        for field in required_fields:
            if field not in role_data:
                raise ValidationError(f"Отсутствует обязательное поле '{field}' в роли")

        # Валидируем код роли
        code = role_data['code']
        if not isinstance(code, str):
            raise ValidationError(f"Код роли должен быть строкой, получено: {type(code)}")

        if not RoleValidator.ROLE_CODE_PATTERN.match(code):
            raise ValidationError(
                f"Некорректный код роли: '{code}'. "
                f"Должен содержать только строчные латинские буквы, цифры и подчеркивания, "
                f"начинаться с буквы"
            )

        # Валидируем уровень
        level = role_data['level']
        if not isinstance(level, int):
            raise ValidationError(f"Уровень роли должен быть целым числом, получено: {type(level)}")

        if not 1 <= level <= 100:
            raise ValidationError(f"Уровень роли должен быть в диапазоне 1-100, получено: {level}")

        # Валидируем категорию
        category = role_data['category']
        if not isinstance(category, str):
            raise ValidationError(f"Категория роли должна быть строкой, получено: {type(category)}")

        # Валидируем разрешения
        permissions = role_data.get('permissions', [])
        if not isinstance(permissions, list):
            raise ValidationError(f"Разрешения должны быть списком, получено: {type(permissions)}")

        for perm in permissions:
            if not isinstance(perm, str):
                raise ValidationError(f"Разрешение должно быть строкой, получено: {type(perm)}")

            # Базовая проверка формата разрешения
            if perm != '*.*' and '*' not in perm and '.' not in perm:
                raise ValidationError(
                    f"Некорректный формат разрешения: '{perm}'. "
                    f"Ожидается формат: 'ресурс.действие' или wildcard"
                )

        # Валидируем наследование
        inherit_from = role_data.get('inherit_from', [])
        if not isinstance(inherit_from, list):
            raise ValidationError(f"Наследование должно быть списком, получено: {type(inherit_from)}")

        for parent_role in inherit_from:
            if not isinstance(parent_role, str):
                raise ValidationError(f"Код родительской роли должен быть строкой, получено: {type(parent_role)}")

    @staticmethod
    def validate_permission_format(permission: str,
                                  allowed_resources: List[str] = None,
                                  allowed_actions: List[str] = None) -> bool:
        """
        Проверяет формат разрешения

        Args:
            permission: Строка разрешения
            allowed_resources: Допустимые ресурсы (опционально)
            allowed_actions: Допустимые действия (опционально)

        Returns:
            True если формат корректен
        """
        if permission == '*.*':
            return True

        if '*' in permission:
            # Wildcard разрешение
            parts = permission.split('.')
            if len(parts) != 2:
                return False

            resource, action = parts

            # Проверяем допустимость wildcard позиции
            if resource != '*' and action != '*':
                return False

            # Проверяем ресурс если не wildcard
            if resource != '*' and allowed_resources:
                if resource not in allowed_resources:
                    return False

            # Проверяем действие если не wildcard
            if action != '*' and allowed_actions:
                if action not in allowed_actions:
                    return False

            return True
        else:
            # Обычное разрешение
            parts = permission.split('.')
            if len(parts) != 2:
                return False

            resource, action = parts

            if allowed_resources and resource not in allowed_resources:
                return False

            if allowed_actions and action not in allowed_actions:
                return False

            return True

class ConfigValidator:
    """Валидатор конфигурации"""

    @staticmethod
    def validate_main_config(config: Dict[str, Any]) -> None:
        """
        Валидирует главную конфигурацию

        Args:
            config: Данные конфигурации

        Raises:
            ValidationError: Если конфигурация невалидна
        """
        if not isinstance(config, dict):
            raise ValidationError("Конфигурация должна быть словарем")

        # Проверяем обязательные секции
        required_sections = ['system', 'permissions']
        for section in required_sections:
            if section not in config:
                raise ValidationError(f"Отсутствует обязательная секция '{section}' в конфигурации")

        # Проверяем system секцию
        system = config['system']
        if 'roles_directory' not in system:
            raise ValidationError("Отсутствует 'roles_directory' в секции system")

        if 'custom_roles_directory' not in system:
            raise ValidationError("Отсутствует 'custom_roles_directory' в секции system")

        # Проверяем permissions секцию
        permissions = config['permissions']
        if 'basic' not in permissions:
            raise ValidationError("Отсутствует 'basic' в секции permissions")

        if 'resources' not in permissions:
            raise ValidationError("Отсутствует 'resources' в секции permissions")
