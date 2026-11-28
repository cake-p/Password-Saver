# Password Saver

[English](#english) | [Русский](#русский)

## English

Password Saver is a Windows console application for generating and managing passwords in a locally encrypted vault.

### Download

Download `PasswordSaver.exe` from the [releases page](https://github.com/cake-p/Password-Saver/releases/).

Run the executable from the folder where you want the vault files to be stored. The application creates and uses its data files in the current working directory.

### Features

- Generate passwords from 1 to 256 characters (12 by default), with optional symbols.
- Add existing password entries and manage saved names, logins, and passwords.
- Browse entries in a paginated list.
- Create timestamped backups and a backup of the previous vault on exit.
- Protect the vault with a password or a randomly generated key file.

### Vault and key files

The vault is stored in the `data` file and encrypted. New vaults use AES-GCM authenticated encryption. If you choose passwordless access, the app generates a key and stores it in `data.key`; keep this file safe and private. Without the key or your vault password, the vault cannot be opened.

Keep a separate backup of the vault and its key. The app creates `data.last.backup` on exit; manual backups are named `data.<timestamp>.backup`.

### Build from source

Install Python and the dependencies, then run these commands from the repository root in PowerShell:

```powershell
python -m pip install pycryptodome pyinstaller
python -m PyInstaller PasswordSaver.spec
```

The executable is created at `dist/PasswordSaver.exe`.

### Tests

```powershell
python -m unittest discover -s tests -v
```

## Русский

Password Saver — консольное приложение для Windows, которое генерирует и хранит пароли в локальном зашифрованном хранилище.

### Скачать

Скачайте `PasswordSaver.exe` со [страницы релиза v1.4](https://github.com/cake-p/Password-Saver/releases/tag/v1.4).

Запустите файл из папки, где должны храниться файлы хранилища. Приложение создаёт и использует их в текущей рабочей папке.

### Возможности

- Генерация паролей длиной от 1 до 256 символов (по умолчанию — 12), с возможностью включить спецсимволы.
- Добавление существующих записей и изменение сохранённых названий, логинов и паролей.
- Просмотр записей с постраничной навигацией.
- Создание резервных копий с отметкой времени и копии предыдущего хранилища при выходе.
- Защита хранилища паролем или случайно сгенерированным ключом.

### Файлы хранилища и ключа

Хранилище находится в файле `data` и хранится в зашифрованном виде. Новые хранилища используют аутентифицированное шифрование AES-GCM. Если выбрать вход без пароля, приложение создаст ключ и сохранит его в `data.key`; храните этот файл в безопасном месте. Без ключа или пароля открыть хранилище невозможно.

Храните отдельную резервную копию хранилища вместе с ключом. При выходе приложение создаёт `data.last.backup`, а резервные копии вручную называются `data.<timestamp>.backup`.

### Сборка из исходного кода

Установите Python и зависимости, затем выполните команды из корневой папки проекта в PowerShell:

```powershell
python -m pip install pycryptodome pyinstaller
python -m PyInstaller PasswordSaver.spec
```

Исполняемый файл будет создан в `dist/PasswordSaver.exe`.

### Тесты

```powershell
python -m unittest discover -s tests -v
```
