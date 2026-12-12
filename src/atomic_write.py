"""Replace a file in one step so an interruption never leaves it half written."""
from os import fsync, remove, replace
from os.path import abspath, basename, dirname, exists
from tempfile import NamedTemporaryFile


def write_atomically(contents, path):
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
