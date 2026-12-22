import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.fernet import Fernet, InvalidToken

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import main as pm  # noqa: E402


PASSWORD = "Correct-Horse-Battery-9!"
DATA_A = [
    {"service": "GitHub", "login": "octocat", "password": "p@ss-1"},
    {"service": "Киви", "login": "user@example.com", "password": "p@ss-2"},
]
DATA_B = DATA_A + [
    {"service": "Steam", "login": "player", "password": "p@ss-3"},
]


def make_legacy_blob(data, password, iterations=None):
    """Файл старого формата: 16 байт соли + Fernet-токен (PBKDF2 480k)."""
    iterations = iterations or pm.LEGACY_PBKDF2_ITERATIONS
    salt = os.urandom(pm.SALT_SIZE)
    key = pm.derive_key(password, salt, iterations)
    token = Fernet(key).encrypt(
        json.dumps(data, ensure_ascii=False).encode("utf-8"))
    return salt + token


class VaultTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pwm_test_")
        self._orig_vault_file = pm.VAULT_FILE
        self._orig_vault_dir = pm.VAULT_DIR
        self._orig_env = os.environ.get(pm.VAULT_PATH_ENV)
        os.environ.pop(pm.VAULT_PATH_ENV, None)
        self.vault = os.path.join(self.tmp, "vault.dat")
        pm.VAULT_FILE = self.vault
        pm.VAULT_DIR = self.tmp

    def tearDown(self):
        pm.VAULT_FILE = self._orig_vault_file
        pm.VAULT_DIR = self._orig_vault_dir
        if self._orig_env is None:
            os.environ.pop(pm.VAULT_PATH_ENV, None)
        else:
            os.environ[pm.VAULT_PATH_ENV] = self._orig_env
        shutil.rmtree(self.tmp, ignore_errors=True)


class VaultFormatTests(VaultTestCase):

    def test_new_format_roundtrip_and_header(self):
        pm.save_vault(DATA_A, PASSWORD)

        with open(self.vault, "rb") as f:
            raw = f.read()

        self.assertTrue(raw.startswith(pm.VAULT_MAGIC))
        version, kdf_id, iterations, salt_len = pm.struct.unpack(
            ">BBIB", raw[len(pm.VAULT_MAGIC):len(pm.VAULT_MAGIC) + 7])
        self.assertEqual(version, pm.VAULT_FORMAT_VERSION)
        self.assertEqual(kdf_id, pm.KDF_PBKDF2_SHA256)
        self.assertEqual(iterations, pm.PBKDF2_ITERATIONS)
        self.assertEqual(iterations, 600_000)
        self.assertEqual(salt_len, pm.SALT_SIZE)
        self.assertEqual(len(raw) > pm.VAULT_HEADER_SIZE, True)
        self.assertNotIn(b"octocat", raw)

        data, source = pm.load_vault_ex(PASSWORD)
        self.assertEqual(source, "main")
        self.assertEqual(data, DATA_A)
        self.assertFalse(os.path.exists(self.vault + ".tmp"))
        self.assertFalse(os.path.exists(self.vault + ".bak"))

    def test_legacy_format_is_readable_and_migrated_on_save(self):
        legacy = make_legacy_blob(DATA_A, "legacy-pass")
        with open(self.vault, "wb") as f:
            f.write(legacy)

        data, source = pm.load_vault_ex("legacy-pass")
        self.assertEqual(data, DATA_A)
        self.assertEqual(source, "main")

        pm.save_vault(data, "legacy-pass")
        with open(self.vault, "rb") as f:
            self.assertTrue(f.read().startswith(pm.VAULT_MAGIC))
        with open(self.vault + ".bak", "rb") as f:
            self.assertEqual(f.read(), legacy)
        self.assertEqual(pm.load_vault("legacy-pass"), DATA_A)

    def test_wrong_password(self):
        pm.save_vault(DATA_A, PASSWORD)
        with self.assertRaises(InvalidToken):
            pm.load_vault("wrong-password")
        with self.assertRaises(InvalidToken):
            pm.load_vault_ex("wrong-password")

    def test_missing_vault_returns_empty(self):
        self.assertEqual(pm.load_vault_ex(PASSWORD), ([], None))
        self.assertEqual(pm.load_vault(PASSWORD), [])

    def test_tampered_header_is_rejected(self):
        pm.save_vault(DATA_A, PASSWORD)
        with open(self.vault, "rb") as f:
            raw = bytearray(f.read())

        bad_version = bytearray(raw)
        bad_version[len(pm.VAULT_MAGIC)] = 99
        with open(self.vault, "wb") as f:
            f.write(bad_version)
        with self.assertRaises(pm.VaultError):
            pm.load_vault(PASSWORD)

        bad_iterations = bytearray(raw)
        bad_iterations[len(pm.VAULT_MAGIC) + 2:
                        len(pm.VAULT_MAGIC) + 6] = (
            (50_000_000).to_bytes(4, "big"))
        with open(self.vault, "wb") as f:
            f.write(bad_iterations)
        with self.assertRaises(pm.VaultError):
            pm.load_vault(PASSWORD)

        bad_kdf = bytearray(raw)
        bad_kdf[len(pm.VAULT_MAGIC) + 1] = 7
        with open(self.vault, "wb") as f:
            f.write(bad_kdf)
        with self.assertRaises(pm.VaultError):
            pm.load_vault(PASSWORD)

        with open(self.vault, "wb") as f:
            f.write(b"short")
        with self.assertRaises(pm.VaultError):
            pm.load_vault(PASSWORD)

    def test_empty_json_list_is_valid(self):
        pm.save_vault([], PASSWORD)
        self.assertEqual(pm.load_vault(PASSWORD), [])


class AtomicSaveTests(VaultTestCase):

    def test_backup_contains_previous_version(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)

        self.assertEqual(pm.load_vault(PASSWORD), DATA_B)
        self.assertEqual(
            pm._load_vault_from_path(self.vault + ".bak", PASSWORD), DATA_A)
        self.assertFalse(os.path.exists(self.vault + ".tmp"))
        self.assertFalse(os.path.exists(self.vault + ".bak.tmp"))

    def test_corrupt_main_falls_back_to_backup(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)

        with open(self.vault, "wb") as f:
            f.write(b"garbage" * 10)

        data, source = pm.load_vault_ex(PASSWORD)
        self.assertEqual(data, DATA_A)
        self.assertEqual(source, "backup")
        self.assertEqual(pm.load_vault(PASSWORD), DATA_A)

    def test_truncated_main_falls_back_to_backup(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)

        with open(self.vault, "wb"):
            pass

        data, source = pm.load_vault_ex(PASSWORD)
        self.assertEqual(data, DATA_A)
        self.assertEqual(source, "backup")

    def test_missing_main_loads_backup(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)
        os.remove(self.vault)

        data, source = pm.load_vault_ex(PASSWORD)
        self.assertEqual(data, DATA_A)
        self.assertEqual(source, "backup")

    def test_both_files_corrupt_raises(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)
        with open(self.vault, "wb") as f:
            f.write(b"broken-1")
        with open(self.vault + ".bak", "wb") as f:
            f.write(b"broken-2")

        with self.assertRaises(pm.VaultError):
            pm.load_vault_ex(PASSWORD)

    def test_corrupt_main_without_backup_raises(self):
        with open(self.vault, "wb") as f:
            f.write(b"broken")
        with self.assertRaises(pm.VaultError):
            pm.load_vault_ex(PASSWORD)

    def test_wrong_password_does_not_silently_load_backup(self):
        pm.save_vault(DATA_A, PASSWORD)
        pm.save_vault(DATA_B, PASSWORD)
        with open(self.vault, "wb") as f:
            f.write(b"broken")
        with self.assertRaises((InvalidToken, pm.VaultError)):
            pm.load_vault_ex("wrong-password")

    def test_no_leftover_tmp_on_failed_backup(self):
        pm.save_vault(DATA_A, PASSWORD)
        with mock.patch.object(pm.shutil, "copy2",
                               side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                pm.save_vault(DATA_B, PASSWORD)
        self.assertFalse(os.path.exists(self.vault + ".tmp"))
        self.assertFalse(os.path.exists(self.vault + ".bak.tmp"))
        # Основной файл не пострадал
        self.assertEqual(pm.load_vault(PASSWORD), DATA_A)


class VaultLocationTests(VaultTestCase):

    def test_env_override(self):
        custom = os.path.join(self.tmp, "sub", "custom.dat")
        os.environ[pm.VAULT_PATH_ENV] = custom
        self.assertIsNone(pm.ensure_vault_location())
        self.assertEqual(pm.VAULT_FILE, os.path.abspath(custom))
        self.assertTrue(os.path.isdir(os.path.dirname(custom)))

    def test_migrates_legacy_vault_without_deleting_it(self):
        target_dir = os.path.join(self.tmp, "appdata", pm.APP_NAME)
        legacy_dir = os.path.join(self.tmp, "legacy")
        os.makedirs(legacy_dir)
        legacy = os.path.join(legacy_dir, "vault.dat")
        blob = make_legacy_blob(DATA_A, PASSWORD)
        with open(legacy, "wb") as f:
            f.write(blob)

        with mock.patch.object(pm, "_default_vault_dir",
                               return_value=target_dir), \
                mock.patch.object(pm, "_legacy_vault_candidates",
                                  return_value=[legacy]):
            source = pm.ensure_vault_location()

        self.assertEqual(source, os.path.abspath(legacy))
        self.assertEqual(pm.VAULT_DIR, target_dir)
        self.assertEqual(pm.VAULT_FILE, os.path.join(target_dir, "vault.dat"))
        with open(pm.VAULT_FILE, "rb") as f:
            self.assertEqual(f.read(), blob)
        self.assertTrue(os.path.exists(legacy))
        self.assertEqual(pm.load_vault(PASSWORD), DATA_A)

    def test_migrates_legacy_backup_when_main_missing(self):
        target_dir = os.path.join(self.tmp, "appdata", pm.APP_NAME)
        legacy_dir = os.path.join(self.tmp, "legacy")
        os.makedirs(legacy_dir)
        legacy_bak = os.path.join(legacy_dir, "vault.dat.bak")
        blob = make_legacy_blob(DATA_A, PASSWORD)
        with open(legacy_bak, "wb") as f:
            f.write(blob)

        with mock.patch.object(pm, "_default_vault_dir",
                               return_value=target_dir), \
                mock.patch.object(pm, "_legacy_vault_candidates",
                                  return_value=[os.path.join(legacy_dir,
                                                             "vault.dat")]):
            source = pm.ensure_vault_location()

        self.assertEqual(source, os.path.abspath(legacy_bak))
        with open(os.path.join(target_dir, "vault.dat"), "rb") as f:
            self.assertEqual(f.read(), blob)
        self.assertTrue(os.path.exists(legacy_bak))

    def test_existing_target_is_not_overwritten(self):
        target_dir = os.path.join(self.tmp, "appdata", pm.APP_NAME)
        os.makedirs(target_dir)
        target = os.path.join(target_dir, "vault.dat")
        with open(target, "wb") as f:
            f.write(b"new-vault")
        legacy = os.path.join(self.tmp, "legacy.dat")
        with open(legacy, "wb") as f:
            f.write(b"old-vault")

        with mock.patch.object(pm, "_default_vault_dir",
                               return_value=target_dir), \
                mock.patch.object(pm, "_legacy_vault_candidates",
                                  return_value=[legacy]):
            source = pm.ensure_vault_location()

        self.assertIsNone(source)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"new-vault")

    def test_no_legacy_vault(self):
        target_dir = os.path.join(self.tmp, "appdata", pm.APP_NAME)
        with mock.patch.object(pm, "_default_vault_dir",
                               return_value=target_dir), \
                mock.patch.object(pm, "_legacy_vault_candidates",
                                  return_value=[]):
            source = pm.ensure_vault_location()
        self.assertIsNone(source)
        self.assertTrue(os.path.isdir(target_dir))
        self.assertEqual(pm.load_vault_ex(PASSWORD), ([], None))


class PasswordPolicyTests(unittest.TestCase):

    def test_min_length_constant(self):
        self.assertEqual(pm.MIN_MASTER_PASSWORD_LENGTH, 12)
        self.assertEqual(pm.APP_VERSION, "1.1.1")

    def test_brand_icon_assets_present(self):
        for name in ("app.ico", "app_icon_32.png", "app_icon_64.png",
                     "app_icon_256.png"):
            path = pm.resource_path("assets", name)
            self.assertTrue(os.path.isfile(path), path)
            self.assertGreater(os.path.getsize(path), 500, path)


@unittest.skipUnless(
    os.name == "nt" and os.environ.get("RUN_CLIPBOARD_TESTS") == "1",
    "Требует интерактивный буфер обмена Windows (RUN_CLIPBOARD_TESTS=1)",
)
class ClipboardTests(unittest.TestCase):

    def test_private_copy_sets_markers_and_clears(self):
        import ctypes
        from ctypes import wintypes

        secret = "Clipboard-Secret-123!"
        self.assertTrue(pm.copy_to_clipboard_private(secret))
        self.assertEqual(pm.read_clipboard_text_native(), secret)

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        user32.CloseClipboard.restype = wintypes.BOOL
        user32.EnumClipboardFormats.argtypes = [wintypes.UINT]
        user32.EnumClipboardFormats.restype = wintypes.UINT
        user32.GetClipboardFormatNameW.argtypes = [
            wintypes.UINT, wintypes.LPWSTR, ctypes.c_int]
        user32.GetClipboardFormatNameW.restype = ctypes.c_int

        self.assertTrue(user32.OpenClipboard(None))
        names = set()
        try:
            fmt = 0
            while True:
                fmt = user32.EnumClipboardFormats(fmt)
                if not fmt:
                    break
                buf = ctypes.create_unicode_buffer(256)
                if user32.GetClipboardFormatNameW(fmt, buf, 256):
                    names.add(buf.value)
        finally:
            user32.CloseClipboard()

        for marker in pm.CLIPBOARD_PRIVATE_FORMATS:
            self.assertIn(marker, names)

        self.assertTrue(pm.clear_clipboard_native())
        self.assertIsNone(pm.read_clipboard_text_native())


if __name__ == "__main__":
    unittest.main()
