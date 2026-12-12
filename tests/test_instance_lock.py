import os
import tempfile
import unittest

from src.instance_lock import acquire_instance_lock


class InstanceLockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, 'data.lock')

    def test_second_lock_is_refused_while_the_first_is_held(self):
        first = acquire_instance_lock(self.path)
        self.addCleanup(os.close, first)

        self.assertIsNone(acquire_instance_lock(self.path))

    def test_leftover_lock_file_does_not_block_the_next_start(self):
        os.close(acquire_instance_lock(self.path))

        second = acquire_instance_lock(self.path)

        self.assertIsNotNone(second)
        os.close(second)


if __name__ == '__main__':
    unittest.main()
