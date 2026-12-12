from json import loads
import sys
from os import remove, system
from os.path import exists
from src.AESCipher import AESCipher, LegacyIntegrityError
from src.instance_lock import acquire_instance_lock
from msvcrt import getch
from src import lib


# Creating a vault overwrites or deletes keys, and its first change replaces
# data.last.backup, so any of these without data means there is data to recover.
RECOVERY_FILES = ('data.key', 'data.key.old', 'data.last.backup')


def _exit_after_key(message):
    # The console window closes with the app, so wait until the message is read.
    print(message + '\n\nНажмите любую клавишу...')
    getch()
    sys.exit()


def _lock_vault_directory():
    try:
        lock = acquire_instance_lock()
    except OSError:
        _exit_after_key('Ошибка: не удалось создать файл data.lock. '
                        'Проверьте права доступа к папке.')
    # The descriptor is never closed on purpose: the lock must last until exit.
    if lock is None:
        _exit_after_key('Программа уже запущена с этим хранилищем. '
                        'Закройте другое окно и запустите снова.')


def _refuse_to_replace_recoverable_vault():
    found = [name for name in RECOVERY_FILES if exists(name)]
    if found:
        _exit_after_key(
            'Файл data не найден, но найдены: ' + ', '.join(found) + '.\n'
            'Новое хранилище не создано, чтобы не потерять эти файлы.\n'
            'Для восстановления скопируйте нужную резервную копию в файл data.\n'
            'Чтобы начать заново, переместите найденные файлы в другую папку.'
        )


def _existing_vault_cipher():
    try:
        lib.resume_secret_change()
        if exists('data.key'):
            return AESCipher(lib.read_key())
    except OSError:
        print('Ошибка: Не удалось прочитать файл data.key. '
              'Проверьте права доступа.')
        sys.exit()
    except ValueError:
        _exit_after_key('Ошибка: файл data.key пуст. Восстановите его из копии.')

    print('Введите пароль: ', end='')
    password = lib.getpass()
    if not password:
        _exit_after_key('Ошибка: пароль не может быть пустым.')
    return AESCipher(password.encode('utf8'))


def _confirm_legacy_migration(has_integrity_sidecar=True):
    if has_integrity_sidecar:
        warning = (
            'Предупреждение: файл старого формата использует AES-CBC. '
            'Файл data.integrity не подтверждает подлинность исходного '
            'хранилища и мог быть создан после изменения файла.\n'
        )
    else:
        warning = (
            'ВНИМАНИЕ: старый файл использует AES-CBC и не имеет файла '
            'data.integrity. AES-CBC не проверяет подлинность данных: '
            'файл мог быть изменён, и успешная расшифровка не доказывает, '
            'что содержимое исходное.\n'
            'Продолжайте только если доверяете происхождению файла и '
            'понимаете риск миграции изменённых данных. '
        )
    print(
        warning + 'Открыть и преобразовать хранилище? (y/n): ',
        end='',
    )
    return getch().lower() == b'y'


def _normalize_vault_entries(data):
    if not isinstance(data, list):
        raise ValueError('Invalid vault format')

    for entry in data:
        if not isinstance(entry, dict):
            raise TypeError('Invalid vault entry')
        if not isinstance(entry.get('name'), str):
            raise TypeError('Invalid vault entry name')
        if not isinstance(entry.get('passwd'), str):
            raise TypeError('Invalid vault entry password')

        login = entry.setdefault('login', False)
        if login is not False and not isinstance(login, str):
            raise TypeError('Invalid vault entry login')
        entry.setdefault('date', 0)
        if not isinstance(entry['date'], int):
            raise TypeError('Invalid vault entry date')

    return data


def _load_vault(crypto):
    with open('data', 'rb') as data_file:
        encrypted_data = data_file.read()

    legacy_integrity = None
    if exists('data.integrity'):
        with open('data.integrity', 'rb') as integrity_file:
            legacy_integrity = integrity_file.read()

    is_legacy = not encrypted_data.startswith(AESCipher.FORMAT_MARKER)
    allow_unauthenticated_legacy = False
    if is_legacy:
        has_integrity_sidecar = legacy_integrity is not None
        if not _confirm_legacy_migration(has_integrity_sidecar):
            print('\nХранилище не изменено.')
            raise SystemExit()
        allow_unauthenticated_legacy = not has_integrity_sidecar
    decoded = loads(crypto.decrypt(
        encrypted_data,
        legacy_integrity,
        allow_unauthenticated_legacy=allow_unauthenticated_legacy,
    ))
    if isinstance(decoded, list):
        data = decoded
    elif isinstance(decoded, dict) and isinstance(decoded.get('data'), list):
        data = decoded['data']
    else:
        raise ValueError('Invalid vault format')
    return _normalize_vault_entries(data), crypto.legacy_data


def main():
    title = 'Password Saver v1.3'
    system('title ' + title)
    system('cls')
    print(title + '\n\nЗагрузка данных...')
    _lock_vault_directory()
    if exists('data'):
        crypto = _existing_vault_cipher()
    else:
        _refuse_to_replace_recoverable_vault()
        crypto = lib.create_data()
        if not crypto:
            sys.exit()

    try:
        data, migrate = _load_vault(crypto)
    except LegacyIntegrityError:
        print('Файл старого формата не защищён проверкой целостности '
              'или файл data.integrity неверен. Данные не изменены.')
        sys.exit()
    except (ValueError, KeyError, IndexError, TypeError, UnicodeDecodeError):
        print('Неверный пароль или повреждённые данные хранилища.')
        sys.exit()
    except OSError:
        print('Ошибка: Не удалось прочитать файл data или data.integrity. '
              'Проверьте права доступа.')
        sys.exit()

    lib.discard_unused_keys()
    if migrate:
        lib.data_save(crypto, data)
        if exists('data.integrity'):
            remove('data.integrity')

    system('cls')
    while True:
        system('cls')
        print('Главное меню\n\n1. Генерация нового пароля\n2. Добавление существующего пароля в список\n'
              '3. Список паролей\n4. Создать резервную копию данных\n5. Настройки\n0. Выход')
        get = getch()
        if get == b'1':
            lib.passwd_generate(crypto, data)
        elif get == b'2':
            lib.passwd_add(crypto, data)
        elif get == b'3':
            lib.passwd_list(crypto, data)
        elif get == b'4':
            lib.passwd_backup(crypto, data)
        elif get == b'5':
            crypto = lib.passwd_settings(crypto, data)
        elif get == b'0':
            sys.exit()
