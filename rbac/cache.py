"""
Кэширование для повышения производительности
"""

import time
import copy
from typing import Dict, Any, Optional
from dataclasses import dataclass

@dataclass
class CacheEntry:
    """Запись в кэше"""
    data: Any
    timestamp: float
    ttl: float  # Time to live в секундах

    def is_expired(self, current_time: float) -> bool:
        """Проверяет истек ли срок записи"""
        if self.ttl <= 0:
            return True  # Нулевой или отрицательный TTL означает мгновенное истечение
        return current_time - self.timestamp > self.ttl


class RBACCache:
    """Кэш RBAC системы"""

    def __init__(self, default_ttl: int = 300):  # 5 минут по умолчанию
        """
        Инициализирует кэш

        Args:
            default_ttl: Время жизни записи по умолчанию в секундах
        """
        self._cache: Dict[str, CacheEntry] = {}
        self.default_ttl = default_ttl

    def set(self, key: str, data: Any, ttl: Optional[int] = None) -> None:
        """
        Сохраняет данные в кэш

        Args:
            key: Ключ кэша
            data: Данные для кэширования
            ttl: Время жизни в секундах (None для значения по умолчанию)
        """
        ttl = ttl or self.default_ttl

        # Создаем глубокую копию данных, чтобы избежать мутации
        try:
            # Пытаемся создать глубокую копию
            data_copy = copy.deepcopy(data)
        except Exception:
            # Если не получается (например, для сложных объектов),
            # используем поверхностную копию
            data_copy = copy.copy(data)

        self._cache[key] = CacheEntry(
            data=data_copy,
            timestamp=time.time(),
            ttl=ttl
        )

    def get(self, key: str) -> Optional[Any]:
        """
        Получает данные из кэша

        Args:
            key: Ключ кэша

        Returns:
            Данные или None если не найдены или истек срок
        """
        if key not in self._cache:
            return None

        entry = self._cache[key]
        current_time = time.time()

        # Проверяем не истек ли срок
        if entry.is_expired(current_time):
            del self._cache[key]
            return None

        # Возвращаем копию данных, чтобы избежать мутации
        try:
            return copy.deepcopy(entry.data)
        except Exception:
            return copy.copy(entry.data)

    def clear(self) -> None:
        """Очищает весь кэш"""
        self._cache.clear()

    def invalidate(self, key: str) -> None:
        """
        Удаляет запись из кэша

        Args:
            key: Ключ кэша
        """
        if key in self._cache:
            del self._cache[key]

    def get_stats(self) -> Dict[str, Any]:
        """
        Возвращает статистику кэша

        Returns:
            Словарь со статистикой
        """
        now = time.time()
        expired_count = 0
        total_size = 0

        for entry in self._cache.values():
            if entry.is_expired(now):
                expired_count += 1

            # Примерная оценка размера
            if hasattr(entry.data, '__sizeof__'):
                total_size += entry.data.__sizeof__()
            else:
                total_size += 100  # Примерная оценка

        return {
            'total_entries': len(self._cache),
            'expired_entries': expired_count,
            'estimated_size_bytes': total_size,
            'default_ttl': self.default_ttl
        }


# Глобальный экземпляр кэша
_cache_instance: Optional[RBACCache] = None

def get_cache() -> RBACCache:
    """
    Возвращает глобальный экземпляр кэша

    Returns:
        Экземпляр RBACCache
    """
    global _cache_instance
    if _cache_instance is None:
        _cache_instance = RBACCache()
    return _cache_instance

def clear_cache() -> None:
    """Очищает глобальный кэш"""
    global _cache_instance
    if _cache_instance is not None:
        _cache_instance.clear()
