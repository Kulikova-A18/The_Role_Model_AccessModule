"""
Тесты для модуля cache.py
"""

import time
import threading
import pytest
from unittest.mock import Mock, patch


class TestCacheEntry:
    """Тесты для класса CacheEntry"""

    def test_cache_entry_creation(self):
        """Тест создания записи кэша"""
        # Импортируем внутри теста чтобы избежать конфликтов
        from rbac.cache import CacheEntry

        data = {"test": "data"}
        timestamp = 1234567890.0
        ttl = 300

        entry = CacheEntry(data=data, timestamp=timestamp, ttl=ttl)

        assert entry.data == data
        assert entry.timestamp == timestamp
        assert entry.ttl == ttl

    def test_cache_entry_repr(self):
        """Тест строкового представления CacheEntry"""
        from rbac.cache import CacheEntry

        entry = CacheEntry(
            data="test_data",
            timestamp=1234567890.0,
            ttl=300
        )

        repr_str = repr(entry)
        assert "CacheEntry" in repr_str
        assert "data=" in repr_str
        assert "timestamp=" in repr_str
        assert "ttl=" in repr_str


class TestRBACCache:
    """Тесты для класса RBACCache"""

    def test_init_with_default_ttl(self):
        """Тест инициализации с TTL по умолчанию"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        assert cache.default_ttl == 300
        assert cache._cache == {}

    def test_init_with_custom_ttl(self):
        """Тест инициализации с пользовательским TTL"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=60)
        assert cache.default_ttl == 60

    def test_set_and_get(self):
        """Тест установки и получения данных из кэша"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=10)
        key = "test_key"
        data = {"name": "test", "value": 42}

        # Устанавливаем значение
        cache.set(key, data)

        # Получаем значение
        retrieved = cache.get(key)

        assert retrieved == data

    def test_set_with_custom_ttl(self):
        """Тест установки данных с пользовательским TTL"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=10)
        key = "test_key"
        data = "test_data"

        cache.set(key, data, ttl=1)  # 1 секунда TTL

        # Проверяем что данные есть сразу после установки
        assert cache.get(key) == data

    def test_get_nonexistent_key(self):
        """Тест получения несуществующего ключа"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        result = cache.get("non_existent_key")
        assert result is None

    def test_get_expired_entry(self):
        """Тест получения истекшей записи"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=0.01)  # Очень маленький TTL
        key = "expired_key"
        data = "expired_data"

        # Устанавливаем данные
        cache.set(key, data)

        # Ждем пока TTL истечет
        time.sleep(0.02)

        # Пытаемся получить истекшие данные
        result = cache.get(key)

        assert result is None
        # Проверяем что запись удалена из кэша
        assert key not in cache._cache

    def test_clear_cache(self):
        """Тест очистки кэша"""
        from rbac.cache import RBACCache

        cache = RBACCache()

        # Добавляем несколько записей
        cache.set("key1", "data1")
        cache.set("key2", "data2")
        cache.set("key3", "data3")

        assert len(cache._cache) == 3

        # Очищаем кэш
        cache.clear()

        assert len(cache._cache) == 0
        assert cache.get("key1") is None
        assert cache.get("key2") is None
        assert cache.get("key3") is None

    def test_invalidate_key(self):
        """Тест удаления конкретного ключа из кэша"""
        from rbac.cache import RBACCache

        cache = RBACCache()

        # Добавляем несколько записей
        cache.set("key1", "data1")
        cache.set("key2", "data2")
        cache.set("key3", "data3")

        # Удаляем один ключ
        cache.invalidate("key2")

        # Проверяем
        assert cache.get("key1") == "data1"
        assert cache.get("key2") is None
        assert cache.get("key3") == "data3"
        assert len(cache._cache) == 2

    def test_invalidate_nonexistent_key(self):
        """Тест удаления несуществующего ключа"""
        from rbac.cache import RBACCache

        cache = RBACCache()

        # Не должно быть исключений
        cache.invalidate("non_existent_key")
        assert True  # Просто проверяем что не упало

    def test_update_existing_key(self):
        """Тест обновления существующего ключа"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        key = "test_key"

        # Устанавливаем первое значение
        cache.set(key, "first_value")
        assert cache.get(key) == "first_value"

        # Обновляем значение
        cache.set(key, "updated_value")
        assert cache.get(key) == "updated_value"

        # Должна быть только одна запись
        assert len(cache._cache) == 1

    def test_get_stats_empty_cache(self):
        """Тест получения статистики пустого кэша"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=1)
        stats = cache.get_stats()

        assert stats['total_entries'] == 0
        assert stats['expired_entries'] == 0
        assert stats['estimated_size_bytes'] == 0
        assert stats['default_ttl'] == 1

    def test_get_stats_with_entries(self):
        """Тест получения статистики кэша с записями"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=10)

        # Добавляем записи
        cache.set("key1", "data1")
        cache.set("key2", {"complex": "data"})

        stats = cache.get_stats()

        assert stats['total_entries'] == 2
        assert stats['expired_entries'] == 0  # Еще не истекли
        assert stats['estimated_size_bytes'] > 0
        assert stats['default_ttl'] == 10

    def test_get_stats_with_expired_entries(self):
        """Тест получения статистики с истекшими записями"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=0.01)  # Очень маленький TTL

        # Добавляем записи
        cache.set("key1", "data1")
        cache.set("key2", "data2")

        # Ждем истечения
        time.sleep(0.02)

        stats = cache.get_stats()

        # Проверяем статистику
        assert stats['total_entries'] == 2
        assert stats['expired_entries'] == 2  # Обе истекли

    def test_cache_with_complex_data(self):
        """Тест кэширования сложных структур данных"""
        from rbac.cache import RBACCache

        cache = RBACCache()

        complex_data = {
            "nested": {
                "list": [1, 2, 3, {"inner": "dict"}],
                "tuple": (1, 2, 3),
                "set": {1, 2, 3}
            }
        }

        cache.set("complex", complex_data)
        retrieved = cache.get("complex")

        # Проверяем что данные корректно сохранены
        assert retrieved["nested"]["list"] == complex_data["nested"]["list"]
        assert list(retrieved["nested"]["tuple"]) == list(complex_data["nested"]["tuple"])
        assert retrieved["nested"]["set"] == complex_data["nested"]["set"]

    def test_cache_with_none_value(self):
        """Тест кэширования значения None"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        cache.set("none_key", None)
        retrieved = cache.get("none_key")

        assert retrieved is None

    def test_cache_with_false_value(self):
        """Тест кэширования значения False"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        cache.set("false_key", False)
        retrieved = cache.get("false_key")

        assert retrieved is False

    def test_cache_with_empty_values(self):
        """Тест кэширования пустых значений"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        test_cases = [
            ("empty_string", ""),
            ("empty_list", []),
            ("empty_dict", {}),
        ]

        for key, value in test_cases:
            cache.set(key, value)
            retrieved = cache.get(key)
            assert retrieved == value

    def test_multiple_instances_independent(self):
        """Тест что разные экземпляры кэша независимы"""
        from rbac.cache import RBACCache

        cache1 = RBACCache()
        cache2 = RBACCache()

        cache1.set("key", "cache1_data")
        cache2.set("key", "cache2_data")

        assert cache1.get("key") == "cache1_data"
        assert cache2.get("key") == "cache2_data"
        assert cache1.get("key") != cache2.get("key")


class TestGlobalCacheFunctions:
    """Тесты для глобальных функций кэша"""

    def test_get_cache_singleton(self):
        """Тест что get_cache возвращает синглтон"""
        from rbac.cache import get_cache, clear_cache

        # Очищаем глобальный кэш перед тестом
        clear_cache()

        cache1 = get_cache()
        cache2 = get_cache()

        # Оба вызова должны вернуть один и тот же объект
        assert cache1 is cache2

        # Проверяем что это действительно RBACCache
        from rbac.cache import RBACCache
        assert isinstance(cache1, RBACCache)

    def test_clear_global_cache(self):
        """Тест очистки глобального кэша"""
        from rbac.cache import get_cache, clear_cache

        cache = get_cache()

        # Добавляем данные в кэш
        cache.set("test_key", "test_data")
        assert cache.get("test_key") == "test_data"

        # Очищаем глобальный кэш
        clear_cache()

        # Проверяем что кэш очищен
        assert cache.get("test_key") is None
        assert len(cache._cache) == 0

    def test_cache_persistence_after_clear(self):
        """Тест что кэш продолжает работать после очистки"""
        from rbac.cache import get_cache, clear_cache

        cache = get_cache()

        # Добавляем данные
        cache.set("key1", "data1")
        cache.set("key2", "data2")

        # Проверяем
        assert cache.get("key1") == "data1"
        assert cache.get("key2") == "data2"

        # Очищаем
        clear_cache()

        # Добавляем новые данные
        cache.set("key3", "data3")

        # Проверяем
        assert cache.get("key1") is None  # Старые данные удалены
        assert cache.get("key2") is None  # Старые данные удалены
        assert cache.get("key3") == "data3"  # Новые данные на месте


class TestCachePerformance:
    """Тесты производительности кэша"""

    def test_concurrent_access_simulation(self):
        """Тест симуляции конкурентного доступа"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        results = []
        lock = threading.Lock()

        def worker(worker_id):
            for i in range(10):
                key = f"key_{worker_id}_{i}"
                value = f"value_{worker_id}_{i}"

                cache.set(key, value)

                retrieved = cache.get(key)

                with lock:
                    results.append((key, retrieved == value))

        # Запускаем несколько потоков
        threads = []
        for i in range(5):
            thread = threading.Thread(target=worker, args=(i,))
            threads.append(thread)
            thread.start()

        # Ждем завершения всех потоков
        for thread in threads:
            thread.join()

        # Проверяем результаты
        assert len(results) == 5 * 10  # 5 потоков * 10 операций

        # Все операции должны быть успешными
        for key, success in results:
            assert success, f"Failed for key: {key}"

    def test_performance_small_cache(self):
        """Тест производительности маленького кэша"""
        from rbac.cache import RBACCache
        import time

        cache = RBACCache()

        # Замеряем время для 1000 операций set
        start = time.time()
        for i in range(1000):
            cache.set(f"key_{i}", f"value_{i}")
        set_time = time.time() - start

        # Замеряем время для 1000 операций get
        start = time.time()
        for i in range(1000):
            cache.get(f"key_{i}")
        get_time = time.time() - start

        # Проверяем что операции выполняются достаточно быстро
        # (это не strict тест, а скорее sanity check)
        assert set_time < 0.1, f"set operations too slow: {set_time}"
        assert get_time < 0.1, f"get operations too slow: {get_time}"


class TestCacheEdgeCases:
    """Тесты граничных случаев"""

    def test_very_small_ttl(self):
        """Тест очень маленького TTL"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=0.001)  # 1 миллисекунда
        key = "tiny_ttl"
        data = "test"

        cache.set(key, data)

        # Сразу после установки должно быть доступно
        assert cache.get(key) == data

        # Ждем и проверяем что истекло
        time.sleep(0.002)
        assert cache.get(key) is None

    def test_zero_ttl_in_constructor(self):
        """Тест нулевого TTL в конструкторе"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=0)
        key = "zero_ttl"
        data = "test"

        cache.set(key, data)

        # С TTL=0 запись должна сразу истекать
        assert cache.get(key) is None

    def test_negative_ttl_in_constructor(self):
        """Тест отрицательного TTL в конструкторе"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=-10)
        key = "negative_ttl"
        data = "test"

        cache.set(key, data)

        # С отрицательным TTL запись должна сразу истекать
        assert cache.get(key) is None

    def test_very_large_ttl(self):
        """Тест очень большого TTL"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=86400 * 365)  # 1 год
        key = "large_ttl"
        data = "test"

        cache.set(key, data)

        # Должно быть доступно
        assert cache.get(key) == data

    def test_special_key_names(self):
        """Тест специальных имен ключей"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        special_keys = [
            "",  # Пустая строка
            " ",  # Пробел
            "\t",  # Табуляция
            "\n",  # Новая строка
            "key with spaces",
            "key.with.dots",
            "key-with-dashes",
            "key_with_underscores",
            "ключ_на_русском",  # Кириллица
            "🔑",  # Эмодзи
            "a" * 100,  # Длинный ключ (уменьшил с 1000 для скорости)
        ]

        for key in special_keys:
            data = f"data_for_{key}"
            cache.set(key, data)
            retrieved = cache.get(key)
            assert retrieved == data, f"Failed for key: {repr(key)}"

    def test_data_mutation_doesnt_affect_cache(self):
        """Тест что мутация данных не влияет на кэшированную копию"""
        from rbac.cache import RBACCache

        cache = RBACCache()
        original_data = {"list": [1, 2, 3], "value": "original"}

        cache.set("mutable", original_data)

        # Меняем оригинальные данные
        original_data["list"].append(4)
        original_data["value"] = "modified"

        # Получаем данные из кэша
        cached_data = cache.get("mutable")

        # Кэшированные данные не должны измениться
        assert cached_data["list"] == [1, 2, 3]
        assert cached_data["value"] == "original"

    def test_cache_with_deeply_nested_data(self):
        """Тест кэширования глубоко вложенных данных"""
        from rbac.cache import RBACCache

        cache = RBACCache()

        # Создаем глубоко вложенную структуру
        data = {"level1": {}}
        current = data["level1"]
        for i in range(2, 11):
            current[f"level{i}"] = {}
            current = current[f"level{i}"]
        current["final"] = "value"

        cache.set("deep", data)
        retrieved = cache.get("deep")

        assert retrieved["level1"]["level2"]["level3"]["level4"] is not None
        assert retrieved["level1"]["level2"]["level3"]["level4"]["level5"]["level6"]["level7"]["level8"]["level9"]["level10"]["final"] == "value"


class TestCacheIntegration:
    """Интеграционные тесты кэша"""

    def test_cache_with_real_rbac_data(self):
        """Тест кэша с реальными данными RBAC"""
        from rbac.cache import get_cache, clear_cache

        # Очищаем глобальный кэш
        clear_cache()
        cache = get_cache()

        # Симулируем данные ролей RBAC
        role_data = {
            "developer": {
                "permissions": ["code.read", "code.write", "gitlab.developer"],
                "level": 70,
                "inherit_from": []
            },
            "teamlead": {
                "permissions": ["deploy.approve", "role.assign"],
                "level": 90,
                "inherit_from": ["developer"]
            }
        }

        # Кэшируем данные
        for role_name, data in role_data.items():
            cache.set(f"role_{role_name}", data)

        # Проверяем получение данных
        dev_data = cache.get("role_developer")
        lead_data = cache.get("role_teamlead")

        assert dev_data["permissions"] == ["code.read", "code.write", "gitlab.developer"]
        assert lead_data["inherit_from"] == ["developer"]

        # Проверяем статистику
        stats = cache.get_stats()
        assert stats['total_entries'] == 2
        assert stats['expired_entries'] == 0

    def test_cache_ttl_for_rbac_data(self):
        """Тест TTL для данных RBAC"""
        from rbac.cache import RBACCache

        cache = RBACCache(default_ttl=2)  # 2 секунды

        role_data = {
            "name": "developer",
            "permissions": ["code.read", "code.write"]
        }

        cache.set("current_role", role_data)

        # Сразу должно быть доступно
        assert cache.get("current_role") == role_data

        # Ждем истечения
        time.sleep(2.1)

        # Теперь должно быть None
        assert cache.get("current_role") is None


class TestMockCache:
    """Тесты с моками"""

    def test_cache_with_mocked_time(self):
        """Тест кэша с замоканным временем"""
        from rbac.cache import RBACCache

        with patch('time.time') as mock_time:
            cache = RBACCache(default_ttl=10)

            # Устанавливаем время на 1000
            mock_time.return_value = 1000
            cache.set("key", "value")

            # Время 1005 - еще не истекло
            mock_time.return_value = 1005
            assert cache.get("key") == "value"

            # Время 1011 - истекло
            mock_time.return_value = 1011
            assert cache.get("key") is None

    def test_cache_entry_expiration_logic(self):
        """Тест логики истечения срока записи"""
        from rbac.cache import CacheEntry

        # Создаем запись с timestamp=1000 и TTL=10
        entry = CacheEntry(data="test", timestamp=1000, ttl=10)

        # Проверяем что в 1005 еще не истекла
        assert entry.timestamp + entry.ttl > 1005

        # Проверяем что в 1011 истекла
        assert entry.timestamp + entry.ttl <= 1011
