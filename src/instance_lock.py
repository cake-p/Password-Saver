"""Lock that keeps two app instances from writing the same vault."""
import msvcrt
import os


LOCK_PATH = 'data.lock'


def acquire_instance_lock(path=LOCK_PATH):
    """Lock `path` and return its descriptor, or None if it is already locked.

    Keep the descriptor open while the vault is in use. Windows drops the lock
    when the process ends, even after a crash, so a leftover file is harmless.
    Raises OSError if the lock file cannot be opened.
    """
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT)
    try:
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
    except OSError:
        os.close(descriptor)
        return None
    return descriptor
