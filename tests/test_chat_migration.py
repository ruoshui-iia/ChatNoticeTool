from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import chat_migration as migration


class MigrationPackageTests(unittest.TestCase):
    def test_roundtrip_preserves_multi_chunk_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = os.urandom(migration.CHUNK_SIZE * 2 + 123)
            source = root / 'source.bin'
            source.write_bytes(data)
            package = root / 'chat.cnpack'
            restored = root / 'restored.bin'
            migration.encrypt_file(source, package, 'correct-password')
            migration.decrypt_file(package, restored, 'correct-password')
            self.assertEqual(restored.read_bytes(), data)

    def test_wrong_password_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.bin'
            source.write_bytes(b'chatnotice')
            package = root / 'chat.cnpack'
            migration.encrypt_file(source, package, 'correct-password')
            with self.assertRaisesRegex(ValueError, '密码错误|损坏'):
                migration.decrypt_file(package, root / 'out.bin', 'wrong-password')

    def test_truncated_package_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.bin'
            source.write_bytes(b'chatnotice')
            package = root / 'chat.cnpack'
            migration.encrypt_file(source, package, 'correct-password')
            package.write_bytes(package.read_bytes()[:-8])
            with self.assertRaisesRegex(ValueError, '不完整|损坏'):
                migration.decrypt_file(package, root / 'out.bin', 'correct-password')

    def test_unsafe_member_paths_are_rejected(self):
        for value in ('../escape', '/absolute', 'C:/drive', r'a\..\b'):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    migration._safe_relative(value)

    def test_short_password_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source.bin'
            source.write_bytes(b'chatnotice')
            with self.assertRaisesRegex(ValueError, '至少需要 8 位'):
                migration.encrypt_file(source, root / 'chat.cnpack', 'short')


if __name__ == '__main__':
    unittest.main()