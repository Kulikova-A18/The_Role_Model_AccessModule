"""
Загрузчик конфигурации RBAC
"""

import os
import glob
from typing import Dict, Any, List, Optional
from .utils import load_yaml_file
from .validator import ConfigValidator
from .exceptions import ConfigError, ValidationError

class ConfigLoader:
    """Загрузчик конфигурации RBAC"""

    def __init__(self, config_dir: str = None):
        """
        Инициализирует загрузчик конфигурации

        Args:
            config_dir: Директория с конфигурацией (по умолчанию 'config')
        """
        if config_dir is None:
            # Определяем директорию относительно расположения модуля
            current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            config_dir = os.path.join(current_dir, 'config')

        self.config_dir = config_dir
        self._main_config = None
        self._all_permissions = None

    def load_main_config(self) -> Dict[str, Any]:
        """
        Загружает главную конфигурацию

        Returns:
            Словарь с основной конфигурацией

        Raises:
            ConfigError: Если файл не найден или поврежден
        """
        if self._main_config is not None:
            return self._main_config

        config_path = os.path.join(self.config_dir, 'rbac-main.yaml')

        try:
            config = load_yaml_file(config_path)
            ConfigValidator.validate_main_config(config)
            self._main_config = config
            return config
        except Exception as e:
            raise ConfigError(f"Ошибка загрузки главной конфигурации: {e}")

    def get_config_value(self, *path: str, default: Any = None) -> Any:
        """
        Получает значение из конфигурации по пути

        Args:
            *path: Путь к значению в конфигурации
            default: Значение по умолчанию

        Returns:
            Значение из конфигурации или default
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
        Генерирует список всех возможных разрешений

        Returns:
            Список всех возможных разрешений
        """
        if self._all_permissions is not None:
            return self._all_permissions

        config = self.load_main_config()

        # Получаем базовые действия и ресурсы
        basic_actions = config['permissions'].get('basic', [])
        resources = config['permissions'].get('resources', [])

        # Генерируем все возможные комбинации
        all_permissions = []
        for resource in resources:
            for action in basic_actions:
                all_permissions.append(f"{resource}.{action}")

        self._all_permissions = sorted(list(set(all_permissions)))
        return self._all_permissions

    def get_roles_directories(self) -> Dict[str, str]:
        """
        Возвращает директории с ролями

        Returns:
            Словарь с путями к директориям ролей
        """
        config = self.load_main_config()

        system_dir = config['system'].get('roles_directory', './roles')
        custom_dir = config['system'].get('custom_roles_directory', './custom_roles')

        # Делаем пути абсолютными относительно config_dir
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
        Возвращает список всех файлов с ролями

        Returns:
            Список абсолютных путей к файлам ролей
        """
        dirs = self.get_roles_directories()
        role_files = []

        # Системные роли
        if os.path.exists(dirs['system']):
            system_files = glob.glob(os.path.join(dirs['system'], '*.yaml'))
            role_files.extend(system_files)

        # Пользовательские роли
        if os.path.exists(dirs['custom']):
            custom_files = glob.glob(os.path.join(dirs['custom'], '*.yaml'))
            role_files.extend(custom_files)

        return role_files

# Глобальный экземпляр загрузчика конфигурации
_config_loader: Optional[ConfigLoader] = None

def get_config_loader() -> ConfigLoader:
    """
    Возвращает глобальный экземпляр загрузчика конфигурации

    Returns:
        Экземпляр ConfigLoader
    """
    global _config_loader
    if _config_loader is None:
        _config_loader = ConfigLoader()
    return _config_loader
