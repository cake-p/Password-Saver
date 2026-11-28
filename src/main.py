from os import system
from os.path import exists
from os import remove
from json import loads
from sys import exit
from src.AESCipher import AESCipher, LegacyIntegrityError
from msvcrt import getch
from src import lib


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
                exit()
        else:
            print('Введите пароль: ', end='')
            crypto = AESCipher(lib.getpass().encode('utf8'))
    else:
        crypto = lib.create_data()
        if not crypto:
            exit()
        
    try:
        with open("data", "rb") as f:
            migrate = False
            encrypted_data = f.read()
            legacy_integrity = None
            if exists('data.integrity'):
                with open('data.integrity', 'rb') as integrity_file:
                    legacy_integrity = integrity_file.read()
            data = loads(crypto.decrypt(encrypted_data, legacy_integrity))
            if isinstance(data, list):
                for i, value in enumerate(data):
                    data[i]['login'] = False
                migrate = crypto.legacy_data
            else:
                data = data['data']
                migrate = crypto.legacy_data
    except LegacyIntegrityError:
        print('Файл старого формата не защищён проверкой целостности '
              'или файл data.integrity неверен. Данные не изменены.')
        exit()
    except (ValueError, KeyError, UnicodeDecodeError):
        print('Неверный пароль!')
        exit()
    except OSError:
        print('Ошибка: Не удалось прочитать файл data или data.integrity. '
              'Проверьте права доступа.')
        exit()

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
            with open("data", "rb") as fr:
                with open("data.last.backup", "wb") as fw:
                    fw.write(fr.read())
            exit()
