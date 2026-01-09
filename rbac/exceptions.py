"""
Исключения модуля RBAC
"""

class RBACError(Exception):
    """Базовое исключение RBAC"""
    pass

class ConfigError(RBACError):
    """Ошибка конфигурации"""
    pass

class RoleNotFoundError(RBACError):
    """Роль не найдена"""
    def __init__(self, role_code):
        self.role_code = role_code
        super().__init__(f"Роль '{role_code}' не найдена")

class ValidationError(RBACError):
    """Ошибка валидации"""
    pass

class PermissionError(RBACError):
    """Ошибка разрешений"""
    pass

class CircularDependencyError(RBACError):
    """Циклическая зависимость в наследовании ролей"""
    def __init__(self, role_code, path):
        self.role_code = role_code
        self.path = path
        super().__init__(f"Обнаружена циклическая зависимость для роли '{role_code}': {' -> '.join(path)}")
