from msvcrt import getch, getwch
from os import fsync, remove, replace, system
from os.path import abspath, basename, dirname, exists
from tempfile import NamedTemporaryFile
from sys import stdout
from time import time
from json import dumps
from datetime import datetime
from secrets import choice
from src.AESCipher import AESCipher
from src.atomic_write import write_atomically
from src.backups import keep_previous_vault, reencrypt_backups
from Crypto.Random import get_random_bytes


MIN_PASSWORD_LENGTH = 8
# Keys that exist only while the vault secret is being changed.
PENDING_KEY_PATH = 'data.key.new'
RETIRED_KEY_PATH = 'data.key.old'
SYMBOL_PASSWORD_CHARACTERS = (
    '1234567890'
    'qwertyuiopasdfghjklzxcvbnm'
    'QWERTYUIOPASDFGHJKLZXCVBNM'
    '~!@#$%^&*()_+|`-=\\\"№;:?/[]{}\',.>,<'
)
ALPHANUMERIC_PASSWORD_CHARACTERS = (
    '1234567890'
    'qwertyuiopasdfghjklzxcvbnm'
    'QWERTYUIOPASDFGHJKLZXCVBNM'
)


def secure_key_file(path):
    import ctypes
    from ctypes import wintypes

    if not hasattr(ctypes, 'WinDLL'):
        raise OSError('Windows file permissions are unavailable')

    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [('sid', ctypes.c_void_p), ('attributes', wintypes.DWORD)]

    class TokenUser(ctypes.Structure):
        _fields_ = [('user', SidAndAttributes)]

    token = wintypes.HANDLE()
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())

    security_descriptor = ctypes.c_void_p()
    sid_string = wintypes.LPWSTR()
    try:
        token_size = wintypes.DWORD()
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(token_size))
        token_user_buffer = ctypes.create_string_buffer(token_size.value)
        if not advapi32.GetTokenInformation(
                token, 1, token_user_buffer, token_size, ctypes.byref(token_size)):
            raise ctypes.WinError(ctypes.get_last_error())
        user_sid = ctypes.cast(
            token_user_buffer, ctypes.POINTER(TokenUser)
        ).contents.user.sid

        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        if not advapi32.ConvertSidToStringSidW(user_sid, ctypes.byref(sid_string)):
            raise ctypes.WinError(ctypes.get_last_error())

        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = (
            wintypes.BOOL
        )
        descriptor = 'D:P(A;;FA;;;{})'.format(sid_string.value)
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor, 1, ctypes.byref(security_descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())

        dacl = ctypes.c_void_p()
        dacl_present = wintypes.BOOL()
        dacl_defaulted = wintypes.BOOL()
        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        if not advapi32.GetSecurityDescriptorDacl(
                security_descriptor, ctypes.byref(dacl_present),
                ctypes.byref(dacl), ctypes.byref(dacl_defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not dacl_present.value or not dacl:
            raise OSError('Could not create a restrictive key-file ACL')

        advapi32.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
        result = advapi32.SetNamedSecurityInfoW(
            abspath(path), 1, 0x00000004 | 0x80000000,
            None, None, dacl, None
        )
        if result:
            raise ctypes.WinError(result)
    finally:
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle(token)
        if security_descriptor:
            kernel32.LocalFree(security_descriptor)
        if sid_string:
            kernel32.LocalFree(sid_string)


def write_key(key, path='data.key'):
    temp_name = None
    try:
        with NamedTemporaryFile(
                'wb', dir=dirname(abspath(path)),
                prefix='.' + basename(path) + '.', suffix='.tmp',
                delete=False) as key_file:
            temp_name = key_file.name
            secure_key_file(temp_name)
            key_file.write(key)
            key_file.flush()
            fsync(key_file.fileno())
        replace(temp_name, path)
        temp_name = None
    finally:
        if temp_name is not None and exists(temp_name):
            remove(temp_name)


def read_key(path='data.key'):
    with open(path, 'rb') as key_file:
        secure_key_file(key_file.name)
        return key_file.read()


def _restore_file(contents, path):
    if contents is None:
        if exists(path):
            remove(path)
        return

    write_atomically(contents, path)


def commit_secret(crypto, data, new_key):
    """Save the vault under a new secret without stranding it if interrupted.

    `new_key` is None when switching to a password. Until the change completes,
    each key that may open the vault stays on disk, so the next start can finish
    or undo it with resume_secret_change().
    """
    old_data = None
    if exists('data'):
        with open('data', 'rb') as data_file:
            old_data = data_file.read()

    if new_key is not None:
        write_key(new_key, PENDING_KEY_PATH)
    elif exists('data.key'):
        replace('data.key', RETIRED_KEY_PATH)

    try:
        data_save(crypto, data)
        if new_key is not None:
            replace(PENDING_KEY_PATH, 'data.key')
        elif exists(RETIRED_KEY_PATH):
            remove(RETIRED_KEY_PATH)
    except OSError:
        # Restore the vault first: if that fails, the keys must stay where they are.
        _restore_file(old_data, 'data')
        if new_key is None and exists(RETIRED_KEY_PATH):
            replace(RETIRED_KEY_PATH, 'data.key')
        elif exists(PENDING_KEY_PATH):
            remove(PENDING_KEY_PATH)
        raise


def _key_opens_vault(key_path):
    with open('data', 'rb') as data_file:
        contents = data_file.read()
    if not contents.startswith(AESCipher.FORMAT_MARKER):
        return False
    try:
        AESCipher(read_key(key_path)).decrypt(contents)
    except ValueError:
        return False
    return True


def resume_secret_change():
    """Adopt a key left by an interrupted change if it is the one that opens `data`."""
    candidates = [PENDING_KEY_PATH]
    if not exists('data.key'):
        candidates.append(RETIRED_KEY_PATH)
    for path in candidates:
        if exists(path) and _key_opens_vault(path):
            replace(path, 'data.key')
            return


def discard_unused_keys():
    """Delete leftover keys. Call only after the vault has been opened."""
    for path in (PENDING_KEY_PATH, RETIRED_KEY_PATH):
        if exists(path):
            remove(path)


def passwd_change_login(crypto, data, data_id):
    system('cls')
    if data[data_id]['login']:
        print('Старый логин: ' + data[data_id]['login'] + '\n')
    print('Введите новый логин: ', end='')
    stdout.flush()
    data[data_id]['login'] = input()
    data_save(crypto, data)
    system('cls')
    print('Название изменено\n\nНажмите любую клавишу...')
    getch()


def data_save(crypto, data, name='data'):
    if name == 'data':
        keep_previous_vault()
    encrypted_data = crypto.encrypt(dumps({
        'version': 2,
        'data': data,
    }))
    temp_name = None
    try:
        with NamedTemporaryFile('wb', dir=dirname(abspath(name)),
                                prefix='.' + basename(name) + '.',
                                suffix='.tmp', delete=False) as f:
            temp_name = f.name
            f.write(encrypted_data)
            f.flush()
            fsync(f.fileno())
        replace(temp_name, name)
        temp_name = None
    finally:
        if temp_name is not None and exists(temp_name):
            try:
                remove(temp_name)
            except OSError:
                pass


def passwd_delete(crypto, data, data_id):
    system('cls')
    print('Для удаления пароля "' + data[data_id]['name'] + '" введите "удалить" без кавычек\n')
    if input().lower() != 'удалить':
        system('cls')
        print('Пароль НЕ удалён\n\nНажмите любую клавишу...')
        getch()
        return False

    del data[data_id]
    data_save(crypto, data)
    system('cls')
    print('Пароль удалён\n\nНажмите любую клавишу...')
    getch()
    return True


def passwd_first_in_list(crypto, data, data_id):
    passwd = data[data_id].copy()
    del data[data_id]
    data.insert(0, passwd)
    data_save(crypto, data)
    system('cls')
    print('Пароль перенесён в начало списка\n\nНажмите любую клавишу...')
    getch()


def passwd_change_passwd(crypto, data, data_id):
    system('cls')
    print('Старый пароль: ' + '*' * len(data[data_id]['passwd']) + '\nВведите новый пароль: ', end='')
    stdout.flush()
    passwd = getpass(new_password=True)
    if passwd is None:
        return False

    system('cls')
    print('Введите его ещё раз: ', end='')
    stdout.flush()
    confirmation = getpass(new_password=True)
    if confirmation is None:
        return False
    if passwd != confirmation:
        print('Неверный пароль!\n\nНажмите любую клавишу...')
        getch()
        return False

    data[data_id]['passwd'] = passwd
    data_save(crypto, data)
    system('cls')
    print('Пароль изменён\n\nНажмите любую клавишу...')
    getch()


def passwd_change_name(crypto, data, data_id):
    system('cls')
    print('Старое название: ' + data[data_id]['name'] + '\nВведите новое название: ', end='')
    stdout.flush()
    data[data_id]['name'] = input()
    data_save(crypto, data)
    system('cls')
    print('Название изменено\n\nНажмите любую клавишу...')
    getch()


def _confirm_password_removal():
    print('Защита паролем будет убрана: открыть хранилище сможет любой, '
          'у кого есть эта папка.\nДля подтверждения введите "да": ', end='')
    return input().strip().lower() == 'да'


def create_data(data=None):
    if data is None:
        data = []
    removes_password = exists('data') and not exists('data.key')
    auto = False
    system('cls')
    while True:
        print('Вы можете придумать и ввести пароль или\nоставить поле пустым и '
              'доступ к паролям будет без пароля (Esc — отмена): ', end='')
        passwd = getpass(new_password=True)
        system('cls')
        if passwd is None:
            return False
        if passwd == '':
            if removes_password and not _confirm_password_removal():
                return False
            auto = True
            passwd = get_random_bytes(512)
            break
        elif len(passwd) >= MIN_PASSWORD_LENGTH:
            break
        else:
            system('cls')
            print('Длина пароля должна быть не меньше {} символов!\n'
                  .format(MIN_PASSWORD_LENGTH))
    if auto:
        crypto = AESCipher(passwd)
    else:
        print('Введите его ещё раз: ', end='')
        stdout.flush()
        confirmation = getpass(new_password=True)
        if confirmation is None:
            return False
        if passwd != confirmation:
            print('Неверный пароль!\n\nНажмите любую клавишу...')
            getch()
            return False
        crypto = AESCipher(passwd.encode('utf8'))
    commit_secret(crypto, data, passwd if auto else None)
    return crypto


def passwd_settings(crypto, data):
    system('cls')
    print('Настройки\n\n1. Изменить пароль/data.key при входе в программу\n0. В главное меню')
    while True:
        get = getch()
        if get == b'1':
            new_crypto = create_data(data)
            if new_crypto:
                print('Обновление резервных копий, не закрывайте окно...')
                updated, skipped = reencrypt_backups(crypto, new_crypto)
                crypto = new_crypto
                system('cls')
                print('Настройки изменены')
                if updated:
                    print('Резервные копии переведены на новые настройки: {}'
                          .format(updated))
                if skipped:
                    print('Не изменены (другой пароль или ключ, старый формат '
                          'или повреждены): {}'.format(skipped))
                print('\nНажмите любую клавишу...')
                getch()
            break
        elif get == b'0':
            break
    return crypto


def passwd_backup(crypto, data):
    system('cls')
    name = None
    backup_created = False
    try:
        timestamp = time()
        timestamp_value = int(timestamp)
        name = 'data.{}.backup'.format(timestamp_value)
        suffix = 1
        while exists(name):
            name = 'data.{}-{}.backup'.format(timestamp_value, suffix)
            suffix += 1
        data_save(crypto, data, name)
        backup_created = True
        with open(name, 'rb') as f:
            crypto.decrypt(f.read())
        print('Резервная копия данных сохранена в ' + name)
    except (OSError, ValueError, KeyError, IndexError, TypeError,
            UnicodeDecodeError):
        if backup_created and exists(name):
            try:
                remove(name)
            except OSError:
                pass
        print('Ошибка: Не удалось сохранить резервную копию данных!')
    print('\nНажмите любую клавишу...')
    getch()


def passwd_generate(crypto, data):
    system('cls')
    passwd = {}
    print('Название для пароля: ', end='')
    passwd['name'] = input()
    print('Логин/почта (можно пропустить): ', end='')
    passwd['login'] = input()
    if passwd['login'] == '':
        passwd['login'] = False
    print('Использовать символы в пароле? По умолчанию, нет (y/n): ', end='')
    if input().lower() in ['y', 'yes', 'да', 'д']:
        symbols = SYMBOL_PASSWORD_CHARACTERS
    else:
        symbols = ALPHANUMERIC_PASSWORD_CHARACTERS
    print('Длина пароля. По умолчанию, 12 (максимум 256): ', end='')
    length_input = input()
    if length_input == '':
        length = 12
    elif length_input.isdigit() and 1 <= int(length_input) <= 256:
        length = int(length_input)
    else:
        print('Введите число от 1 до 256; используется значение по умолчанию 12.')
        length = 12
        
    while True:
        system('cls')
        passwd['passwd'] = ''.join(choice(symbols) for _ in range(length))
        print('Пароль: ' + passwd['passwd'] + '\nПересоздать? (y/n) ', end='')
        if input().lower() in ['n', 'no', 'н', 'нет', '']:
            break
    
    passwd['date'] = int(time())
    data.insert(0, passwd)
    data_save(crypto, data)
        
    
def passwd_add(crypto, data):
    system('cls')
    passwd = {}
    print('Добавление пароля\n\nНазвание для пароля: ', end='')
    passwd['name'] = input()
    print('Логин/почта (можно пропустить): ', end='')
    passwd['login'] = input()
    if passwd['login'] == '':
        passwd['login'] = False
    print('Введите пароль: ', end='')
    passwd['passwd'] = getpass(new_password=True)
    if passwd['passwd'] is None:
        return False
    print('Введите пароль ещё раз: ', end='')
    confirmation = getpass(new_password=True)
    if confirmation is None:
        return False
    if passwd['passwd'] != confirmation:
        print('Неверный пароль!')
        getch()
        return False
    else:
        passwd['date'] = int(time())
        data.insert(0, passwd)
        data_save(crypto, data)
        return True


def passwd_show(crypto, data, data_id, show=False):
    passwd = data[data_id]
    system('cls')
    print('Название: ' + passwd['name'])
    if passwd['login']:
        print('Логин: ' + passwd['login'])
    print('Дата создания: ' + str(datetime.fromtimestamp(passwd['date']).strftime("%d.%m.%y %H:%M")))
    if show:
        print('Пароль: ' + passwd['passwd'])
        print('\n1. Скрыть пароль')
    else:
        print('Пароль: ' + '*' * len(passwd['passwd']))
        print('\n1. Показать пароль')
    print('2. Изменить название\n3. Изменить логин\n4. Изменить пароль\n'
          '5. Изменить дату (не работает)\n6. Поднять в списке\n7. Удалить\n0. В главное меню')
    while True:
        get = getch()
        if get == b'1':
            passwd_show(crypto, data, data_id, not show)
            break
        elif get == b'2':
            passwd_change_name(crypto, data, data_id)
            break
        elif get == b'3':
            passwd_change_login(crypto, data, data_id)
            break
        elif get == b'4':
            passwd_change_passwd(crypto, data, data_id)
            break
        # elif get == b'5':
        #    print('Не работает')
        elif get == b'6':
            passwd_first_in_list(crypto, data, data_id)
            break
        elif get == b'7':
            passwd_delete(crypto, data, data_id)
            break
        elif get == b'0':
            break


def has_next_page(data, page):
    return len(data) > 7 * (page + 1)


def passwd_list(crypto, data, j=0):
    page = j
    while True:
        system('cls')
        print('Список паролей\n')
        start = page * 7
        for option, entry in enumerate(data[start:start + 7], start=1):
            print(str(option) + '. ' + entry['name'])
        if page > 0:
            print('8. Назад')
        if has_next_page(data, page):
            print('9. Далее')
        print('0. В главное меню')

        key = getch()
        if key in (b'1', b'2', b'3', b'4', b'5', b'6', b'7'):
            entry_index = start + int(key) - 1
            if entry_index < len(data):
                passwd_show(crypto, data, entry_index)
                return
        elif key == b'8' and page > 0:
            page -= 1
            continue
        elif key == b'9' and has_next_page(data, page):
            page += 1
            continue
        elif key == b'0':
            return True
        system('cls')


def getpass(asterisk=True, new_password=False):
    """Read masked input.

    With `new_password`, return None if the user presses Esc or types something
    that cannot be read reliably, so that it is never saved by mistake.
    """
    stdout.flush()
    text = ''
    skip = False
    high_surrogate = None
    ambiguous = False
    while True:
        get = getwch()
        if skip:
            skip = False
            continue

        if get == '\xe0' or get == '\x00':
            # getwch returns \xe0 both for an arrow key and for a typed "à".
            ambiguous = ambiguous or get == '\xe0'
            skip = True
            continue

        codepoint = ord(get)
        if 0xd800 <= codepoint <= 0xdbff:
            high_surrogate = codepoint
            continue
        elif 0xdc00 <= codepoint <= 0xdfff:
            if high_surrogate is None:
                continue
            get = chr(0x10000 + ((high_surrogate - 0xd800) << 10)
                      + (codepoint - 0xdc00))
            high_surrogate = None
        else:
            high_surrogate = None

        if get == '\r':
            print()
            if new_password and ambiguous:
                print('Символ "à" и клавиши-стрелки в новом пароле не '
                      'поддерживаются.\nПароль не сохранён.\n\n'
                      'Нажмите любую клавишу...')
                getch()
                return None
            return text
        elif get == '\x08':
            if len(text) > 0:
                text = text[:-1]
                stdout.write('\b \b')
                stdout.flush()
        elif get == '\x1b':
            if new_password:
                print()
                return None
            continue
        else:
            text += get
            if asterisk:
                stdout.write('*')
            else:
                stdout.write(get)
            stdout.flush()
