from json import loads
import sys
from os import remove, system
from os.path import exists
from src.AESCipher import AESCipher, LegacyIntegrityError
from msvcrt import getch
from src import lib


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
    if exists('data'):
        if exists('data.key'):
            try:
                crypto = AESCipher(lib.read_key())
            except OSError:
                print('Ошибка: Не удалось прочитать файл data.key. '
                      'Проверьте права доступа.')
                sys.exit()
        else:
            print('Введите пароль: ', end='')
            crypto = AESCipher(lib.getpass().encode('utf8'))
    else:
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
            if not lib.backup_previous_vault():
                print('Предупреждение: не удалось обновить data.last.backup.')
            sys.exit()
