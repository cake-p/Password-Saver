from msvcrt import getch, getwch
from os import fsync, remove, replace, system
from os.path import abspath, basename, dirname, exists
from tempfile import NamedTemporaryFile
from sys import stdout
from time import time
from json import dumps
from datetime import datetime
from src.AESCipher import AESCipher
from Crypto.Random.random import choice
from Crypto.Random import get_random_bytes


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

    temp_name = None
    try:
        with NamedTemporaryFile(
                'wb', dir=dirname(abspath(path)),
                prefix='.' + basename(path) + '.',
                suffix='.tmp', delete=False) as temp_file:
            temp_name = temp_file.name
            temp_file.write(contents)
            temp_file.flush()
            fsync(temp_file.fileno())
        replace(temp_name, path)
        temp_name = None
    finally:
        if temp_name is not None and exists(temp_name):
            try:
                remove(temp_name)
            except OSError:
                pass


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
    passwd = getpass()
    
    system('cls')
    print('Введите его ещё раз: ', end='')
    stdout.flush()
    if passwd != getpass():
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


def create_data(data=[]):
    auto = False
    system('cls')
    while True:
        print('Вы можете придумать и ввести пароль или\nоставить поле пустым и доступ к паролям будет без пароля: ',
              end='')
        passwd = getpass()
        system('cls')
        if passwd == '':
            auto = True
            passwd = get_random_bytes(512)
            break
        elif len(passwd) > 2:
            break
        else:
            system('cls')
            print('Длина пароля должна быть не меньше 3 символов!\n')
    if auto:
        crypto = AESCipher(passwd)
    else:
        print('Введите его ещё раз: ', end='')
        stdout.flush()
        if passwd != getpass():
            print('Неверный пароль!\n\nНажмите любую клавишу...')
            getch()
            return False
        crypto = AESCipher(passwd.encode('utf8'))
    old_data = None
    if exists('data'):
        with open('data', 'rb') as data_file:
            old_data = data_file.read()
    data_save(crypto, data)
    try:
        if auto:
            write_key(passwd)
        elif exists('data.key'):
            remove('data.key')
    except Exception as error:
        try:
            _restore_file(old_data, 'data')
        except Exception as rollback_error:
            raise rollback_error from error
        raise
    return crypto


def passwd_settings(crypto, data):
    system('cls')
    print('Настройки\n\n1. Изменить пароль/data.key при входе в программу\n0. В главное меню')
    while True:
        get = getch()
        if get == b'1':
            new_crypto = create_data(data)
            if new_crypto:
                crypto = new_crypto
                system('cls')
                print('Настройки изменены\n\nНажмите любую клавишу...')
                getch()
            break
        elif get == b'0':
            break
    return crypto


def passwd_backup(crypto, data):
    system('cls')
    try:
        name = 'data.' + str(int(time())) + '.backup'
        data_save(crypto, data, name)
        with open(name, 'rb') as f:
            crypto.decrypt(f.read())
        print('Резервная копия данных сохранена в ' + name)
    except (OSError, ValueError, KeyError, UnicodeDecodeError):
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
        symbols = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                   'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p',
                   'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'z',
                   'x', 'c', 'v', 'b', 'n', 'm', 'Q', 'W', 'E', 'R',
                   'T', 'Y', 'U', 'I', 'O', 'P', 'A', 'S', 'D', 'F',
                   'G', 'H', 'J', 'K', 'L', 'Z', 'X', 'C', 'V', 'B',
                   'N', 'M', '~', '!', '@', '#', '$', '%', '^', '&',
                   '*', '(', ')', '_', '+', '|', '`', '-', '=', '\\',
                   '"', '№', ';', ':', '?', '/', '[', ']', '{', '}',
                   '\'', '.', '>', ',', '<']
    else:
        symbols = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                   'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p',
                   'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'z',
                   'x', 'c', 'v', 'b', 'n', 'm', 'Q', 'W', 'E', 'R',
                   'T', 'Y', 'U', 'I', 'O', 'P', 'A', 'S', 'D', 'F',
                   'G', 'H', 'J', 'K', 'L', 'Z', 'X', 'C', 'V', 'B',
                   'N', 'M']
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
        passwd['passwd'] = ''
        for i in range(length):
            passwd['passwd'] = passwd['passwd'] + choice(symbols)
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
    passwd['passwd'] = getpass()
    print('Введите пароль ещё раз: ', end='')
    if passwd['passwd'] != getpass():
        print('Неверный пароль!')
        getch()
    else:
        passwd['date'] = int(time())
        data.insert(0, passwd)
        data_save(crypto, data)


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
    system('cls')
    while True:
        print('Список паролей\n')
        i = 0
        l = len(data)
        # print(data)
        while True:
            if j*7+i > l-1 or i > 6:
                break
                
            print(str((i+1) % 8) + '. ' + data[j*7+i]['name'])
            i = i + 1
        if j > 0:
            print('8. Назад')
        if has_next_page(data, j):
            print('9. Далее')
        print('0. В главное меню')
    
        get = getch()
        if get == b'1' and j*7+1 <= l:
            passwd_show(crypto, data, j*7)
            break
        elif get == b'2' and j*7+2 <= l:
            passwd_show(crypto, data, j*7+1)
            break
        elif get == b'3' and j*7+3 <= l:
            passwd_show(crypto, data, j*7+2)
            break
        elif get == b'4' and j*7+4 <= l:
            passwd_show(crypto, data, j*7+3)
            break
        elif get == b'5' and j*7+5 <= l:
            passwd_show(crypto, data, j*7+4)
            break
        elif get == b'6' and j*7+6 <= l:
            passwd_show(crypto, data, j*7+5)
            break
        elif get == b'7' and j*7+7 <= l:
            passwd_show(crypto, data, j*7+6)
            break
        elif get == b'8' and j > 0:
            passwd_list(crypto, data, j-1)
            break
        elif get == b'9' and has_next_page(data, j):
            passwd_list(crypto, data, j+1)
            break
        elif get == b'0':
            return True
        else:
            system('cls')


def getpass(asterisk=True):
    stdout.flush()
    text = ''
    skip = False
    high_surrogate = None
    while True:
        get = getwch()
        if skip:
            skip = False
            continue

        if get == '\xe0' or get == '\x00':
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
            return text
        elif get == '\x08':
            if len(text) > 0:
                text = text[:-1]
                stdout.write('\b \b')
                stdout.flush()
        elif get == ' ' or get == '\x1b':
            continue
        else:
            text = text + get
            if asterisk:
                stdout.write('*')
            else:
                stdout.write(get)
            stdout.flush()
