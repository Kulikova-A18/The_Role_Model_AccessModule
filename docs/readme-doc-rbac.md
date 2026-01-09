# Документация по системе RBAC

## Оглавление

1. [Введение](#введение)
2. [Обзор архитектуры](#обзор-архитектуры)
3. [Структура файлов](#структура-файлов)
4. [Подробное описание файлов](#подробное-описание-файлов)
   - [Главный конфигурационный файл](#1-главный-конфигурационный-файл-rbac-mainyaml)
   - [Файлы ролей](#2-файлы-ролей-в-директории-roles)
   - [Пользовательские роли](#3-пользовательские-роли-в-директории-custom_roles)
   - [Загрузчик ролей](#4-файл-загрузки-ролей-role_loaderyaml)
5. [Справочник по YAML структуре](#справочник-по-yaml-структуре)
   - [Структура роли](#структура-роли)
   - [Разрешения и их форматы](#разрешения-и-их-форматы)
   - [Интеграции](#интеграции)
6. [Практическое руководство](#практическое-руководство)
   - [Добавление новой роли](#добавление-новой-роли)
   - [Модификация существующей роли](#модификация-существующей-роли)
   - [Добавление нового разрешения](#добавление-нового-разрешения)
   - [Настройка интеграций](#настройка-интеграций)
7. [Примеры использования](#примеры-использования)
   - [Пример 1: Создание роли "Мобильный разработчик"](#пример-1-создание-роли-мобильный-разработчик)
   - [Пример 2: Расширение роли "Разработчик"](#пример-2-расширение-роли-разработчик)
   - [Пример 3: Создание роли с наследованием](#пример-3-создание-роли-с-наследованием)
8. [Валидация и тестирование](#валидация-и-тестирование)
9. [Логирование и мониторинг](#логирование-и-мониторинг)
10. [Часто задаваемые вопросы (FAQ)](#часто-задаваемые-вопросы-faq)
11. [Миграция и обновления](#миграция-и-обновления)
12. [Безопасность и лучшие практики](#безопасность-и-лучшие-практики)

## Введение

Система Role-Based Access Control (RBAC) - это гибкая и расширяемая система управления доступом на основе ролей. Данная документация описывает структуру конфигурационных файлов YAML и предоставляет руководство по их использованию и расширению.

**Основные возможности:**
- Модульная архитектура с разделением ролей на отдельные файлы
- Поддержка наследования ролей
- Интеграция с внешними системами (GitLab, SonarQube, Nexus и др.)
- Детальное логирование всех операций
- Возможность добавления пользовательских ролей без изменения системных файлов

## Обзор архитектуры

```
rbac_config/
├── rbac-main.yaml              # Главный конфигурационный файл
├── role_loader.yaml            # Конфигурация загрузчика ролей
├── roles/                      # Системные роли (поставляются с системой)
│   ├── admin.yaml
│   ├── developer.yaml
│   ├── devops.yaml
│   └── ... (15 файлов ролей)
└── custom_roles/               # Пользовательские роли (добавляются пользователем)
    ├── data_scientist.yaml
    └── ... (любое количество файлов)
```

## Структура файлов

### 1. Главный конфигурационный файл (`rbac-main.yaml`)

Это центральный файл конфигурации, который содержит:
- Общие настройки системы
- Определения базовых разрешений
- Пути к файлам ролей
- Настройки интеграций
- Параметры безопасности и логирования

**Важные секции:**
- `system`: Основные настройки системы
- `permissions`: Определения всех типов разрешений
- `role_files`: Пути к файлам системных и пользовательских ролей
- `integrations`: Настройки интеграций с внешними системами

### 2. Файлы ролей (в директории `roles/`)

Каждая роль находится в отдельном YAML файле. Стандартные роли:
- `admin.yaml` - Администратор системы
- `teamlead.yaml` - Руководитель команды
- `developer.yaml` - Разработчик
- `devops.yaml` - DevOps-инженер
- `qa.yaml` - QA-инженер
- и другие...

### 3. Пользовательские роли (в директории `custom_roles/`)

Директория для пользовательских ролей. Любой файл с расширением `.yaml` в этой директории будет автоматически загружен как роль.

### 4. Файл загрузки ролей (`role_loader.yaml`)

Определяет порядок загрузки ролей и параметры валидации.

## Подробное описание файлов

### 1. Главный конфигурационный файл (`rbac-main.yaml`)

#### Секция `system`
```yaml
system:
  name: "RBAC Access Control System"
  version: "2.1.0"
  debug_mode: false
  roles_directory: "./roles"
  custom_roles_directory: "./custom_roles"
```

| Параметр | Описание | Пример |
|----------|----------|--------|
| `name` | Название системы | "RBAC Access Control System" |
| `version` | Версия конфигурации | "2.1.0" |
| `debug_mode` | Режим отладки | `true`/`false` |
| `roles_directory` | Путь к системным ролям | "./roles" |
| `custom_roles_directory` | Путь к пользовательским ролям | "./custom_roles" |

#### Секция `permissions`
```yaml
permissions:
  basic:
    - "read"
    - "create"
    - "write"
  resources:
    - "user"
    - "project"
    - "code"
  permission_format: "{{resource}}.{{action}}"
```

| Параметр | Описание | Пример значения |
|----------|----------|-----------------|
| `basic` | Базовые действия CRUD | ["read", "create", "update", "delete"] |
| `resources` | Ресурсы системы | ["user", "project", "code", "deploy"] |
| `permission_format` | Формат разрешения | "{{resource}}.{{action}}" |

#### Секция `role_files`
```yaml
role_files:
  system:
    admin: "./roles/admin.yaml"
    developer: "./roles/developer.yaml"
  custom: "./custom_roles/*.yaml"
```

**Важно:** Для добавления новой системной роли необходимо добавить запись в этот раздел.

### 2. Структура файла роли

Каждый файл роли имеет следующую структуру:

```yaml
role:
  code: "developer"                    # Уникальный код роли
  name: "Разработчик"                  # Человеко-читаемое название
  description: "Разработка и поддержка кода" # Описание
  category: "technical_implementation" # Категория роли
  level: 70                            # Уровень доступа (1-100)
  is_system: false                     # Системная ли роль
  can_be_assigned: true                # Можно ли назначать пользователям
  
  inherit_from: []                     # Наследование от других ролей
  
  permissions:                         # Список разрешений
    - "code.read"
    - "code.write"
    
  integrations:                        # Интеграционные права
    gitlab: "developer"
    sonarqube: "user"
    
  constraints:                         # Ограничения
    cannot_delete_production: true
    require_code_review: true
    
  capabilities:                        # Дополнительные возможности
    - "create_pull_requests"
    - "run_unit_tests"
```

### Параметры роли

| Параметр | Тип | Обязательный | Описание | Пример |
|----------|-----|--------------|----------|--------|
| `code` | string | Да | Уникальный идентификатор роли | "developer" |
| `name` | string | Да | Название роли | "Разработчик" |
| `description` | string | Да | Описание роли | "Разработка и поддержка кода" |
| `category` | string | Да | Категория из `role_categories` | "technical_implementation" |
| `level` | integer | Да | Уровень доступа (1-100) | 70 |
| `is_system` | boolean | Да | Системная роль (true/false) | false |
| `can_be_assigned` | boolean | Да | Можно назначать пользователям | true |
| `inherit_from` | array | Нет | Список ролей для наследования | ["analyst"] |
| `permissions` | array | Да | Список разрешений | ["code.read", "code.write"] |
| `integrations` | object | Нет | Интеграционные права | {gitlab: "developer"} |
| `constraints` | object | Нет | Ограничения роли | {max_projects: 5} |
| `capabilities` | array | Нет | Дополнительные возможности | ["create_reports"] |

## Справочник по YAML структуре

### Структура роли

#### Базовые поля
```yaml
role:
  code: "role_code"          # Уникальный код (латинские буквы, нижний регистр)
  name: "Название роли"      # Локализованное название
  description: "Описание..." # Подробное описание
  category: "category_name"  # Должен существовать в rbac-main.yaml
  level: 50                  # Целое число от 1 до 100
```

#### Наследование
```yaml
inherit_from:
  - "base_role_1"
  - "base_role_2"
```

**Важно:** Наследование должно быть ацикличным. Система проверяет наличие циклов при загрузке.

#### Разрешения
```yaml
permissions:
  - "resource.action"        # Базовый формат
  - "*.read"                # Wildcard - все ресурсы на чтение
  - "user.*"                # Wildcard - все действия с пользователями
  - "integration.service"   # Интеграционное разрешение
```

#### Интеграции
```yaml
integrations:
  gitlab: "role_in_gitlab"      # Роль в GitLab
  sonarqube: "role_in_sonar"    # Роль в SonarQube
  aws: "IAMRoleName"           # IAM роль в AWS
```

### Разрешения и их форматы

#### 1. Базовые разрешения
Формат: `ресурс.действие`
- `user.read` - чтение пользователей
- `project.create` - создание проектов
- `code.write` - запись кода

#### 2. Wildcard разрешения
- `*.read` - чтение всех ресурсов
- `user.*` - все действия с пользователями
- `*.*` - полный доступ (только для admin)

#### 3. Интеграционные разрешения
Формат: `сервис.право`
- `gitlab.developer` - права разработчика в GitLab
- `sonarqube.user` - права пользователя в SonarQube
- `aws.AdministratorAccess` - права администратора в AWS

### Интеграции

Система поддерживает интеграцию со следующими сервисами:
- **GitLab** - система контроля версий
- **SonarQube** - статический анализ кода
- **Nexus** - хранение артефактов
- **Jenkins** - CI/CD
- **Kubernetes** - оркестрация контейнеров
- **AWS/Azure** - облачные провайдеры

## Практическое руководство

### Добавление новой роли

#### Шаг 1: Определите параметры роли
1. **code**: Уникальный код (только латинские буквы, нижний регистр)
2. **name**: Название на русском/английском
3. **description**: Четкое описание обязанностей
4. **category**: Выберите из существующих или добавьте новую в `rbac-main.yaml`
5. **level**: Определите уровень доступа относительно других ролей

#### Шаг 2: Создайте файл роли
Создайте новый файл в директории `custom_roles/`:
```bash
touch custom_roles/ваша_роль.yaml
```

#### Шаг 3: Заполните шаблон
Используйте следующий шаблон:

```yaml
role:
  code: "ваш_код"
  name: "Название роли"
  description: "Описание роли и обязанностей"
  category: "категория"
  level: 60
  is_system: false
  can_be_assigned: true
  
  # Наследование (опционально)
  inherit_from: 
    - "базовая_роль"
  
  # Разрешения
  permissions:
    - "ресурс.действие"
    - "другой_ресурс.действие"
  
  # Интеграции (опционально)
  integrations:
    gitlab: "роль_в_gitlab"
  
  # Ограничения (опционально)
  constraints:
    параметр: значение
  
  # Возможности (опционально)
  capabilities:
    - "возможность_1"
  
  # Метаданные (рекомендуется)
  metadata:
    created_by: "ваш_email"
    created_date: "2024-03-20"
    version: "1.0"
```

#### Шаг 4: Добавьте категорию (если новая)
Если вы используете новую категорию, добавьте её в `rbac-main.yaml`:
```yaml
role_categories:
  ваша_категория:
    name: "Название категории"
    roles: ["ваш_код"]
```

#### Шаг 5: Перезапустите систему
Система автоматически загрузит новую роль при следующем запуске.

### Модификация существующей роли

#### Для системных ролей:
1. Откройте соответствующий файл в `roles/`
2. Внесите изменения
3. Увеличьте версию в метаданных (если есть)
4. Перезапустите систему

**Пример добавления разрешения:**
```yaml
# Было:
permissions:
  - "code.read"
  - "code.write"

# Стало:
permissions:
  - "code.read"
  - "code.write"
  - "code.review"  # Добавлено новое разрешение
```

#### Для пользовательских ролей:
Процесс аналогичен, но файлы находятся в `custom_roles/`

### Добавление нового разрешения

#### Шаг 1: Определите формат разрешения
Решите, какой тип разрешения вам нужен:
1. **Базовое**: `ресурс.действие`
2. **Интеграционное**: `сервис.право`

#### Шаг 2: Добавьте ресурс или действие (если нужно)
В `rbac-main.yaml` в секции `permissions`:

```yaml
permissions:
  resources:
    - "существующий_ресурс"
    - "новый_ресурс"  # Добавьте здесь
```

#### Шаг 3: Используйте разрешение в роли
Добавьте разрешение в список `permissions` нужной роли:

```yaml
permissions:
  - "существующее_разрешение"
  - "новый_ресурс.действие"  # Добавьте здесь
```

### Настройка интеграций

#### Добавление новой интеграции
В `rbac-main.yaml` в секции `integrations`:

```yaml
integrations:
  новая_интеграция:
    enabled: true
    base_url: "https://example.com"
    roles_mapping:
      admin: "admin_in_service"
      developer: "user_in_service"
```

#### Использование интеграции в роли
В файле роли:

```yaml
integrations:
  новая_интеграция: "роль_в_сервисе"
```

## Примеры использования

### Пример 1: Создание роли "Мобильный разработчик"

**Файл:** `custom_roles/mobile_developer.yaml`

```yaml
role:
  code: "mobile_developer"
  name: "Мобильный разработчик"
  description: "Разработка мобильных приложений для iOS и Android"
  category: "technical_implementation"
  level: 70
  is_system: false
  can_be_assigned: true
  
  # Наследуем базовые права разработчика
  inherit_from: ["developer"]
  
  # Специфичные для мобильной разработки разрешения
  permissions:
    - "mobile.build"
    - "mobile.test"
    - "mobile.deploy"
    - "appstore.publish"
    - "playstore.publish"
    - "mobile.analytics.view"
  
  # Интеграции с мобильными сервисами
  integrations:
    firebase: "developer"
    appstoreconnect: "appmanager"
    googleplay: "release_manager"
    fastlane: "user"
  
  # Ограничения
  constraints:
    max_apps_in_development: 3
    require_qa_before_release: true
    store_review_required: true
  
  # Дополнительные возможности
  capabilities:
    - "build_ios_apps"
    - "build_android_apps"
    - "manage_app_certificates"
    - "analyze_crash_reports"
  
  # Метаданные
  metadata:
    created_by: "mobile-team@company.com"
    created_date: "2024-03-20"
    version: "1.0"
    tags: ["mobile", "ios", "android", "development"]
```

### Пример 2: Расширение роли "Разработчик"

**Файл:** `roles/developer.yaml` (добавление новых разрешений)

```yaml
# Существующий файл с добавлениями:
role:
  code: "developer"
  # ... существующие поля ...
  
  permissions:
    # Существующие разрешения:
    - "code.read"
    - "code.write"
    - "code.review"
    - "repository.clone"
    - "repository.push"
    
    # Новые разрешения:
    - "ai.copilot.use"           # Разрешение использовать AI помощники
    - "code.security.scan"       # Запуск security сканирования
    - "dependency.update"        # Обновление зависимостей
    - "performance.profile"      # Профилирование производительности
  
  # Новые интеграции:
  integrations:
    gitlab: "developer"
    sonarqube: "user"
    github_copilot: "user"       # Новая интеграция
    snyk: "developer"           # Новая интеграция
  
  # Новые возможности:
  capabilities:
    - "create_pull_requests"
    - "run_unit_tests"
    - "use_ai_coding_assistant"  # Новая возможность
    - "run_security_checks"      # Новая возможность
```

### Пример 3: Создание роли с наследованием

**Файл:** `custom_roles/senior_developer.yaml`

```yaml
role:
  code: "senior_developer"
  name: "Старший разработчик"
  description: "Опытный разработчик с правами код-ревью и менторства"
  category: "technical_implementation"
  level: 80  # Выше чем у обычного разработчика
  is_system: false
  can_be_assigned: true
  
  # Наследуем от разработчика и добавляем архитектора
  inherit_from: 
    - "developer"
    - "architect"  # Частичное наследование
  
  # Дополнительные разрешения для senior
  permissions:
    - "code.review.approve"      # Утверждение код-ревью
    - "mentor.assign"           # Назначение ментора
    - "technical.interview"      # Проведение технических собеседований
    - "architecture.review"      # Участие в архитектурных ревью
    - "production.incident.resolve" # Разрешение инцидентов в production
  
  # Интеграции
  integrations:
    gitlab: "maintainer"        # Больше прав чем у developer
    sonarqube: "admin"          # Админ в SonarQube
    pagerduty: "responder"      # Может отвечать на инциденты
  
  # Ограничения
  constraints:
    can_approve_merge_requests: true
    can_deploy_to_production: true
    max_mentees: 3
  
  # Возможности
  capabilities:
    - "approve_code_changes"
    - "mentor_junior_developers"
    - "participate_in_architecture_decisions"
    - "handle_production_issues"
  
  metadata:
    created_by: "techlead@company.com"
    created_date: "2024-03-20"
    version: "1.0"
    requires_approval: true  # Назначение требует одобрения
```

## Валидация и тестирование

### Автоматическая валидация

Система выполняет автоматическую валидацию при загрузке:

1. **Проверка синтаксиса YAML**
2. **Проверка обязательных полей**
3. **Валидация формата разрешений**
4. **Проверка наследования на циклы**
5. **Проверка уникальности кодов ролей**

### Ручное тестирование

#### 1. Проверка синтаксиса YAML
```bash
# Установите yamllint если нет
pip install yamllint

# Проверьте файл
yamllint custom_roles/ваша_роль.yaml
```

#### 2. Проверка структуры
```bash
# Пример скрипта для проверки
python -c "
import yaml
with open('custom_roles/ваша_роль.yaml') as f:
    data = yaml.safe_load(f)
    required = ['code', 'name', 'description', 'category', 'level']
    for field in required:
        if field not in data.get('role', {}):
            print(f'Отсутствует обязательное поле: {field}')
            exit(1)
    print('Файл валиден')
"
```

#### 3. Тестирование загрузки
Создайте тестовый скрипт:

```python
# test_role_loader.py
import yaml
import glob

def test_role_loading():
    # Загрузите все роли из custom_roles
    role_files = glob.glob("custom_roles/*.yaml")
    
    for role_file in role_files:
        print(f"Тестирование {role_file}")
        try:
            with open(role_file) as f:
                role_data = yaml.safe_load(f)
                
            # Проверка обязательных полей
            assert 'role' in role_data, "Отсутствует секция 'role'"
            role = role_data['role']
            
            required_fields = ['code', 'name', 'description', 'category', 'level']
            for field in required_fields:
                assert field in role, f"Отсутствует поле: {field}"
                
            print(f"  ✓ {role['code']} - OK")
            
        except Exception as e:
            print(f"  ✗ Ошибка: {e}")

if __name__ == "__main__":
    test_role_loading()
```

## Логирование и мониторинг

### Настройка логирования

В `rbac-main.yaml` настройте логирование:

```yaml
logging:
  level: "INFO"
  files:
    access_log:
      path: "/var/log/rbac/access.log"
    role_loader_log:
      path: "/var/log/rbac/role_loader.log"  # Лог загрузки ролей
```

### Мониторинг загрузки ролей

Система логирует следующие события:
1. **Успешная загрузка роли**
2. **Ошибки валидации**
3. **Конфликты имен ролей**
4. **Циклические зависимости в наследовании**
5. **Время загрузки каждой роли**

### Пример логов
```
[2024-03-20 10:30:45] [INFO] [role_loader] Загрузка роли: developer
[2024-03-20 10:30:45] [INFO] [role_loader] Роль developer загружена успешно
[2024-03-20 10:30:46] [WARNING] [role_loader] Роль custom_role конфликтует с существующей ролью
[2024-03-20 10:30:46] [ERROR] [role_loader] Ошибка валидации в custom_roles/invalid.yaml: Отсутствует поле 'code'
```

## Часто задаваемые вопросы (FAQ)

### Q1: Как добавить новую категорию ролей?
**A:** Добавьте категорию в `rbac-main.yaml`:
```yaml
role_categories:
  новая_категория:
    name: "Название категории"
    roles: ["роль1", "роль2"]
```

### Q2: Что делать при конфликте имен ролей?
**A:** Система не загрузит роль с конфликтующим именем. Измените `code` роли или удалите существующую.

### Q3: Как работает наследование разрешений?
**A:** Роль наследует ВСЕ разрешения от родительских ролей. Порядок наследования важен - разрешения объединяются.

### Q4: Можно ли переопределить разрешения при наследовании?
**A:** Да, если дочерняя роль определяет разрешение, которое уже есть у родителя, используется разрешение дочерней роли.

### Q5: Как удалить роль?
**A:** Удалите соответствующий YAML файл из `custom_roles/` или закомментируйте запись в `rbac-main.yaml`.

### Q6: Как временно отключить роль?
**A:** Переименуйте файл, добавив расширение `.disabled`:
```bash
mv custom_roles/роль.yaml custom_roles/роль.yaml.disabled
```

### Q7: Как сделать резервную копию конфигурации?
**A:** Скопируйте всю директорию `rbac_config/`:
```bash
cp -r rbac_config/ rbac_config_backup_$(date +%Y%m%d)/
```

## Миграция и обновления

### Миграция с версии 2.0 на 2.1

1. **Скопируйте старую конфигурацию**
2. **Создайте новую структуру директорий**
3. **Разделите роли на отдельные файлы**
4. **Обновите ссылки в `rbac-main.yaml`**
5. **Протестируйте загрузку**

### Скрипт миграции

```python
# migrate_roles.py
import yaml
import os

def migrate_roles(old_config, new_dir):
    # Загрузите старую конфигурацию
    with open(old_config) as f:
        config = yaml.safe_load(f)
    
    # Создайте директории
    os.makedirs(os.path.join(new_dir, 'roles'), exist_ok=True)
    os.makedirs(os.path.join(new_dir, 'custom_roles'), exist_ok=True)
    
    # Разделите роли на файлы
    for role_code, role_data in config.get('roles', {}).items():
        filename = os.path.join(new_dir, 'roles', f'{role_code}.yaml')
        
        role_structure = {
            'role': {
                'code': role_code,
                **role_data
            }
        }
        
        with open(filename, 'w') as f:
            yaml.dump(role_structure, f, allow_unicode=True, default_flow_style=False)
    
    print(f"Миграция завершена. Роли сохранены в {new_dir}/")

# Использование
migrate_roles('old_rbac_config.yaml', 'rbac_config')
```

## Безопасность и лучшие практики

### 1. Принцип минимальных привилегий
- Назначайте только необходимые разрешения
- Используйте уровни доступа (level) для контроля эскалации привилегий
- Регулярно пересматривайте назначенные разрешения

### 2. Валидация входных данных
- Всегда проверяйте YAML файлы перед загрузкой
- Используйте схемы валидации
- Отклоняйте файлы с неизвестными полями

### 3. Аудит и мониторинг
- Ведите логи всех изменений ролей
- Настройте алерты на подозрительные изменения
- Регулярно проводите аудит назначенных ролей

### 4. Резервное копирование
- Регулярно создавайте бэкапы конфигурации
- Храните историю изменений в системе контроля версий
- Имейте план восстановления на случай сбоя

### 5. Документирование
- Документируйте все пользовательские роли
- Вести changelog изменений
- Создавайте схемы зависимостей ролей

### Пример политики безопасности
```yaml
# security_policy.yaml
security_policy:
  role_creation:
    require_approval: true
    approvers: ["admin", "security_lead"]
    max_level_for_custom_roles: 80
  
  validation:
    require_code_review: true
    automated_testing: true
    security_scan: true
  
  monitoring:
    log_all_role_changes: true
    alert_on_high_level_assignments: true
    regular_audit_schedule: "monthly"
```

## Заключение

Данная система RBAC предоставляет гибкий и расширяемый механизм управления доступом. Ключевые преимущества:

1. **Модульность**: Каждая роль в отдельном файле
2. **Расширяемость**: Легкое добавление пользовательских ролей
3. **Безопасность**: Встроенная валидация и проверки
4. **Интегрируемость**: Поддержка внешних систем
5. **Масштабируемость**: Подходит для больших организаций

Для получения дополнительной помощи или сообщения об ошибках, обратитесь к документации или свяжитесь с командой поддержки.

