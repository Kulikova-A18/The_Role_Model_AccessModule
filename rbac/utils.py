"""
Вспомогательные утилиты
"""

import os
import yaml
from typing import Any, Dict, List
from .exceptions import ConfigError

def load_yaml_file(file_path: str) -> Dict[str, Any]:
    """
    Загружает YAML файл

    Args:
        file_path: Путь к YAML файлу

    Returns:
        Словарь с данными из YAML

    Raises:
        ConfigError: Если файл не найден или некорректен
    """
    if not os.path.exists(file_path):
        raise ConfigError(f"Файл не найден: {file_path}")

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except yaml.YAMLError as e:
        raise ConfigError(f"Ошибка парсинга YAML в файле {file_path}: {e}")
    except Exception as e:
        raise ConfigError(f"Ошибка чтения файла {file_path}: {e}")

def normalize_permission(permission: str) -> str:
    """
    Нормализует строку разрешения

    Args:
        permission: Строка разрешения

    Returns:
        Нормализованная строка разрешения
    """
    return permission.strip().lower()

def expand_wildcard_permissions(permissions: List[str],
                               all_permissions: List[str]) -> List[str]:
    """
    Расширяет wildcard разрешения (*.*, *.read, user.* и т.д.)

    Args:
        permissions: Список разрешений с wildcard
        all_permissions: Все возможные разрешения

    Returns:
        Список разрешений без wildcard
    """
    expanded = []

    for perm in permissions:
        perm = normalize_permission(perm)

        if perm == '*.*':
            # Полный доступ - добавляем все разрешения
            expanded.extend(all_permissions)
        elif '*' in perm:
            # Частичный wildcard
            resource, action = perm.split('.') if '.' in perm else (perm, '*')

            if resource == '*' and action != '*':
                # *.action - все ресурсы с указанным действием
                for full_perm in all_permissions:
                    if '.' in full_perm:
                        _, perm_action = full_perm.split('.')
                        if perm_action == action:
                            expanded.append(full_perm)
            elif resource != '*' and action == '*':
                # resource.* - все действия для указанного ресурса
                for full_perm in all_permissions:
                    if '.' in full_perm:
                        perm_resource, _ = full_perm.split('.')
                        if perm_resource == resource:
                            expanded.append(full_perm)
            else:
                # Неизвестный формат wildcard
                expanded.append(perm)
        else:
            # Обычное разрешение без wildcard
            expanded.append(perm)

    # Удаляем дубликаты и сортируем
    return sorted(list(set(expanded)))

def resolve_inheritance(role_code: str,
                       roles_data: Dict[str, Dict],
                       visited: List[str] = None) -> List[str]:
    """
    Рекурсивно разрешает наследование ролей

    Args:
        role_code: Код роли
        roles_data: Данные всех ролей
        visited: Список посещенных ролей (для обнаружения циклов)

    Returns:
        Список кодов всех унаследованных ролей

    Raises:
        CircularDependencyError: При обнаружении циклической зависимости
    """
    if visited is None:
        visited = []

    if role_code in visited:
        raise CircularDependencyError(role_code, visited + [role_code])

    if role_code not in roles_data:
        return []

    visited.append(role_code)

    inherited_roles = []
    role_data = roles_data[role_code]

    # Получаем роли для наследования
    inherit_from = role_data.get('inherit_from', [])

    # Рекурсивно добавляем унаследованные роли
    for parent_role in inherit_from:
        parent_inherited = resolve_inheritance(parent_role, roles_data, visited.copy())
        inherited_roles.extend(parent_inherited)
        inherited_roles.append(parent_role)

    # Удаляем дубликаты и возвращаем
    return sorted(list(set(inherited_roles)))
