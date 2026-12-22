import base64
import json
import math
import os
import secrets
import shutil
import string
import struct
import sys
import time
import tkinter as tk

import customtkinter as ctk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Версия приложения (показывается в интерфейсе и используется в релизах)
APP_NAME = "MyPassManager"
APP_VERSION = "1.1.1"

# Через сколько секунд бездействия сейф закрывается сам
IDLE_LOCK_SECONDS = 300

# Через сколько секунд очищается скопированный пароль
CLIPBOARD_CLEAR_SECONDS = 20

# Минимальная длина мастер-пароля для новых хранилищ
MIN_MASTER_PASSWORD_LENGTH = 12

# Параметры шифрования
PBKDF2_ITERATIONS = 600_000
LEGACY_PBKDF2_ITERATIONS = 480_000
SALT_SIZE = 16

# Формат файла: "PWMGR1\0\0" + версия + KDF + итерации + длина соли + соль + Fernet-токен
VAULT_MAGIC = b"PWMGR1\x00\x00"
VAULT_FORMAT_VERSION = 1
KDF_PBKDF2_SHA256 = 1
VAULT_HEADER_SIZE = len(VAULT_MAGIC) + 1 + 1 + 4 + 1 + SALT_SIZE

# Переменная окружения для нестандартного пути (тесты, переносимые сборки)
VAULT_PATH_ENV = "PASSMANAGER_VAULT"


class VaultError(Exception):
    """Ошибка формата или целостности файла хранилища."""


def resource_path(*parts: str) -> str:
    """Путь к ресурсу рядом с main.py или внутри onefile-сборки PyInstaller."""
    base = getattr(sys, "_MEIPASS", None)
    if base is None:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, *parts)


def _default_vault_dir() -> str:
    base = os.environ.get("APPDATA") or os.path.join(
        os.path.expanduser("~"), ".config")
    return os.path.join(base, APP_NAME)


VAULT_DIR = _default_vault_dir()
VAULT_FILE = os.path.join(VAULT_DIR, "vault.dat")

# Настройка тёмной темы интерфейса
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ==========================================
# БЛОК 0. ПАЛИТРА И ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ==========================================
BG = "#070b14"
BG_SOFT = "#0a1220"
GLASS = "#101a2d"
GLASS_HOVER = "#15223b"
GLASS_DEEP = "#0a1424"
BORDER_SOFT = "#1c2a45"
BORDER = "#2a3d61"
BORDER_HOVER = "#3a5a94"
ACCENT = "#4f7cff"
ACCENT_HOVER = "#7097ff"
TEXT = "#eaf0ff"
MUTED = "#8496b8"
DANGER = "#ff5f72"
DANGER_HOVER = "#e04457"
SUCCESS = "#3ddc97"
WARN = "#ffb454"

FONT = "Segoe UI"
EMOJI_FONT = "Segoe UI Emoji"
MONO = "Consolas"

SERVICE_COLORS = [
    "#2a4275",
    "#3d3a78",
    "#245c63",
    "#5a3a5f",
    "#4d4a2a",
    "#2f5a4e",
]


def hex_to_rgb(value: str):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def rgb_to_hex(rgb):
    return "#%02x%02x%02x" % tuple(
        max(0, min(255, int(round(channel)))) for channel in rgb
    )


def mix(color_a: str, color_b: str, t: float) -> str:
    """Плавно смешивает два цвета (t от 0 до 1)."""
    t = max(0.0, min(1.0, t))
    a, b = hex_to_rgb(color_a), hex_to_rgb(color_b)
    return rgb_to_hex(tuple(a[i] + (b[i] - a[i]) * t for i in range(3)))


def ease_out(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1 - (1 - t) ** 3


def plural_ru(count: int, one: str, few: str, many: str) -> str:
    if count % 10 == 1 and count % 100 != 11:
        return one
    if 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
        return few
    return many


# ==========================================
# БЛОК 1. ГЕНЕРАТОР ПАРОЛЕЙ (настройки как у Bitwarden)
# ==========================================
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"


def generate_password(length: int = 16, use_lower: bool = True,
                      use_upper: bool = True, use_digits: bool = True,
                      use_symbols: bool = True) -> str:
    """Генерирует пароль из выбранных наборов символов."""
    if length < 4:
        raise ValueError("Длина пароля должна быть не меньше 4")
    pools = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("Выберите хотя бы один набор символов")
    alphabet = "".join(pools)
    return "".join(secrets.choice(alphabet) for _ in range(length))


def password_strength(password: str):
    """Возвращает (0..4, подпись, цвет) для индикатора надёжности."""
    if not password:
        return 0, "—", MUTED
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    kinds = sum((
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    if kinds >= 3:
        score += 1
    score = min(score, 4)
    labels = ["Очень слабый", "Слабый", "Средний", "Хороший", "Отличный"]
    colors = [DANGER, "#ff8a5c", WARN, "#7fd4a8", SUCCESS]
    return score, labels[score], colors[score]


# ==========================================
# БЛОК 2. КРИПТОГРАФИЯ (ШИФРОВАНИЕ И КЛЮЧИ)
# ==========================================
def derive_key(master_password: str, salt: bytes,
               iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Превращает мастер-пароль и случайную 'соль' в криптографический ключ."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,  # Высокое число повторений замедляет подбор пароля
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def _encrypt_vault_payload(data: list, master_password: str) -> bytes:
    """Собирает файл нового формата: заголовок + соль + зашифрованные данные."""
    salt = os.urandom(SALT_SIZE)
    key = derive_key(master_password, salt, PBKDF2_ITERATIONS)
    json_bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
    token = Fernet(key).encrypt(json_bytes)
    header = (
        VAULT_MAGIC
        + struct.pack(">BBI", VAULT_FORMAT_VERSION, KDF_PBKDF2_SHA256,
                      PBKDF2_ITERATIONS)
        + bytes([SALT_SIZE])
    )
    return header + salt + token


def _decrypt_vault_payload(raw: bytes, master_password: str) -> list:
    """Расшифровывает хранилище нового формата или старого (соль + токен)."""
    if len(raw) < SALT_SIZE:
        raise VaultError("Файл хранилища повреждён")

    if raw.startswith(VAULT_MAGIC):
        # magic (8) + версия, KDF, итерации, длина соли (7) = 15 байт до соли
        salt_offset = len(VAULT_MAGIC) + 7
        if len(raw) < VAULT_HEADER_SIZE:
            raise VaultError("Файл хранилища повреждён")
        version, kdf_id, iterations, salt_len = struct.unpack(
            ">BBIB", raw[len(VAULT_MAGIC):salt_offset])
        if version != VAULT_FORMAT_VERSION:
            raise VaultError("Неподдерживаемая версия хранилища")
        if kdf_id != KDF_PBKDF2_SHA256:
            raise VaultError("Неподдерживаемый алгоритм хранилища")
        if not 100_000 <= iterations <= 5_000_000 or salt_len != SALT_SIZE:
            raise VaultError("Файл хранилища повреждён")
        salt = raw[salt_offset:salt_offset + salt_len]
        token = raw[salt_offset + salt_len:]
    else:
        # Старый формат (1.0.x): первые 16 байт — соль, дальше Fernet-токен,
        # ключ выводился с 480 000 итераций.
        iterations = LEGACY_PBKDF2_ITERATIONS
        salt = raw[:SALT_SIZE]
        token = raw[SALT_SIZE:]

    if not token:
        raise VaultError("Файл хранилища повреждён")

    key = derive_key(master_password, salt, iterations)
    decrypted_bytes = Fernet(key).decrypt(token)
    try:
        data = json.loads(decrypted_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Файл хранилища повреждён") from exc
    if not isinstance(data, list):
        raise VaultError("Файл хранилища повреждён")
    return data


def _write_vault_atomic(payload: bytes):
    """Пишет файл атомарно: .tmp + fsync + os.replace, старую версию — в .bak."""
    directory = os.path.dirname(os.path.abspath(VAULT_FILE))
    os.makedirs(directory, exist_ok=True)
    tmp = VAULT_FILE + ".tmp"
    bak = VAULT_FILE + ".bak"
    bak_tmp = bak + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(VAULT_FILE):
            shutil.copy2(VAULT_FILE, bak_tmp)
            os.replace(bak_tmp, bak)
        os.replace(tmp, VAULT_FILE)
    finally:
        for leftover in (tmp, bak_tmp):
            try:
                if os.path.exists(leftover):
                    os.remove(leftover)
            except OSError:
                pass


def save_vault(data: list, master_password: str):
    """Шифрует список паролей и атомарно записывает в файл."""
    _write_vault_atomic(_encrypt_vault_payload(data, master_password))


def _load_vault_from_path(path: str, master_password: str) -> list:
    with open(path, "rb") as f:
        raw = f.read()
    return _decrypt_vault_payload(raw, master_password)


def load_vault_ex(master_password: str):
    """Возвращает (данные, источник), где источник — 'main', 'backup' или None.

    Если основной файл повреждён, пробует резервную копию `.bak`.
    """
    main_error = None
    if os.path.exists(VAULT_FILE):
        try:
            return _load_vault_from_path(VAULT_FILE, master_password), "main"
        except (InvalidToken, VaultError, OSError) as exc:
            main_error = exc

    bak = VAULT_FILE + ".bak"
    if os.path.exists(bak):
        try:
            return _load_vault_from_path(bak, master_password), "backup"
        except (InvalidToken, VaultError, OSError) as exc:
            if main_error is None:
                main_error = exc

    if main_error is not None:
        raise main_error
    return [], None


def load_vault(master_password: str) -> list:
    """Читает файл и расшифровывает базу. Если файла нет — возвращает []."""
    data, _source = load_vault_ex(master_password)
    return data


def _legacy_vault_candidates():
    """Где может лежать vault.dat от старых версий (рядом с exe/скриптом или в CWD)."""
    candidates = []
    if getattr(sys, "frozen", False):
        candidates.append(os.path.join(os.path.dirname(sys.executable), "vault.dat"))
    else:
        candidates.append(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "vault.dat"))
    candidates.append(os.path.join(os.getcwd(), "vault.dat"))
    unique = []
    seen = set()
    for candidate in candidates:
        path = os.path.abspath(candidate)
        key = os.path.normcase(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def ensure_vault_location():
    """Выбирает путь к хранилищу и переносит старый vault.dat в %APPDATA%.

    Возвращает путь, откуда хранилище было скопировано, либо None.
    Старый файл не удаляется — копия остаётся на месте.
    """
    global VAULT_DIR, VAULT_FILE
    override = os.environ.get(VAULT_PATH_ENV, "").strip()
    if override:
        VAULT_FILE = os.path.abspath(override)
        VAULT_DIR = os.path.dirname(VAULT_FILE) or "."
        os.makedirs(VAULT_DIR, exist_ok=True)
        return None

    VAULT_DIR = _default_vault_dir()
    try:
        os.makedirs(VAULT_DIR, exist_ok=True)
    except OSError:
        # Если папку данных создать нельзя, работаем рядом с приложением
        VAULT_DIR = (os.path.dirname(sys.executable)
                     if getattr(sys, "frozen", False)
                     else os.path.dirname(os.path.abspath(__file__)))
        VAULT_FILE = os.path.join(VAULT_DIR, "vault.dat")
        return None

    VAULT_FILE = os.path.join(VAULT_DIR, "vault.dat")
    if os.path.exists(VAULT_FILE):
        return None

    target = os.path.abspath(VAULT_FILE)
    for candidate in _legacy_vault_candidates():
        if os.path.normcase(candidate) == os.path.normcase(target):
            continue
        source = None
        if os.path.isfile(candidate):
            source = candidate
        elif os.path.isfile(candidate + ".bak"):
            source = candidate + ".bak"
        if source is None:
            continue
        try:
            shutil.copy2(source, VAULT_FILE)
            return source
        except OSError:
            try:
                if os.path.exists(VAULT_FILE) and os.path.getsize(VAULT_FILE) == 0:
                    os.remove(VAULT_FILE)
            except OSError:
                pass
    return None


# ==========================================
# БЛОК 2b. БУФЕР ОБМЕНА (WINDOWS)
# ==========================================
_WIN32_CLIPBOARD = None
CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
CLIPBOARD_PRIVATE_FORMATS = (
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
)


def _get_win32_clipboard():
    """Ленивая инициализация Win32 API для работы с буфером обмена."""
    global _WIN32_CLIPBOARD
    if os.name != "nt":
        return None
    if _WIN32_CLIPBOARD is not None:
        return _WIN32_CLIPBOARD

    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT

    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL

    _WIN32_CLIPBOARD = {
        "ctypes": ctypes,
        "user32": user32,
        "kernel32": kernel32,
    }
    return _WIN32_CLIPBOARD


def _open_clipboard_native(retries: int = 12):
    api = _get_win32_clipboard()
    if api is None:
        return None
    for _ in range(retries):
        if api["user32"].OpenClipboard(None):
            return api
        time.sleep(0.02)
    return None


def _set_clipboard_bytes(api, fmt: int, payload: bytes) -> bool:
    kernel32 = api["kernel32"]
    user32 = api["user32"]
    handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(payload))
    if not handle:
        return False
    pointer = kernel32.GlobalLock(handle)
    if not pointer:
        kernel32.GlobalFree(handle)
        return False
    api["ctypes"].memmove(pointer, payload, len(payload))
    kernel32.GlobalUnlock(handle)
    if not user32.SetClipboardData(fmt, handle):
        kernel32.GlobalFree(handle)
        return False
    return True


def copy_to_clipboard_private(text: str) -> bool:
    """Копирует текст с пометками, исключающими его из истории и облака Windows."""
    if not text or os.name != "nt":
        return False
    api = _open_clipboard_native()
    if api is None:
        return False
    user32 = api["user32"]
    try:
        if not user32.EmptyClipboard():
            return False
        if not _set_clipboard_bytes(
                api, CF_UNICODETEXT, (text + "\0").encode("utf-16-le")):
            user32.EmptyClipboard()
            return False
        for name in CLIPBOARD_PRIVATE_FORMATS:
            fmt = user32.RegisterClipboardFormatW(name)
            if not fmt or not _set_clipboard_bytes(
                    api, fmt, b"\x00\x00\x00\x00"):
                # Не оставляем пароль в буфере, если пометки не установились
                user32.EmptyClipboard()
                return False
        return True
    finally:
        user32.CloseClipboard()


def read_clipboard_text_native():
    """Возвращает текст из буфера обмена или None."""
    if os.name != "nt":
        return None
    api = _open_clipboard_native()
    if api is None:
        return None
    user32 = api["user32"]
    kernel32 = api["kernel32"]
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        pointer = kernel32.GlobalLock(handle)
        if not pointer:
            return None
        try:
            return api["ctypes"].wstring_at(pointer)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def clear_clipboard_native() -> bool:
    if os.name != "nt":
        return False
    api = _open_clipboard_native()
    if api is None:
        return False
    try:
        return bool(api["user32"].EmptyClipboard())
    finally:
        api["user32"].CloseClipboard()


# ==========================================
# БЛОК 3. ЖИВОЙ ФОН («жидкое стекло», aurora)
# ==========================================
ORB_SPECS = [
    # fx, fy — базовая позиция; rf — радиус; ax/ay — амплитуда дрейфа
    dict(fx=0.16, fy=0.12, rf=0.74, color="#1e3f8c", ax=0.05, ay=0.035,
         speed=0.55, phase=0.0, intensity=0.58),
    dict(fx=0.88, fy=0.28, rf=0.62, color="#4a2a86", ax=0.045, ay=0.05,
         speed=0.41, phase=2.1, intensity=0.42),
    dict(fx=0.54, fy=1.05, rf=0.80, color="#116878", ax=0.06, ay=0.03,
         speed=0.33, phase=4.2, intensity=0.36),
]


class AuroraBackground:
    """Мягкие переливающиеся пятна на canvas — имитация «жидкого стекла».

    Анимация нарочно лёгкая: мало слоёв, обновление по реальному времени и
    пауза во время прокрутки списка, чтобы колесико не подтормаживало.
    """

    TICK_MS = 50            # ~20 кадров/с — плавно для медленного дрейфа
    RING_COUNT = 18         # меньше овалов, чем в 22, но без заметных ступеней
    BAND_COUNT = 22
    PARTICLE_COUNT = 16

    def __init__(self, canvas: tk.Canvas):
        self.canvas = canvas
        self._items = []      # (canvas_id, orb_index, radius)
        self._particles = []  # [canvas_id, fx, fy, phase, radius, color_idx]
        self._orbs = [dict(spec, base_r=0.0) for spec in ORB_SPECS]
        self._w, self._h = 980, 680
        self._t = 0.0
        self._last_time = time.monotonic()
        self._pause_until = 0.0
        self._tick_job = None
        self._resize_job = None
        self._particle_colors = [
            mix("#0a1424", "#7f9fe0", 0.10 + 0.22 * (i / 4))
            for i in range(5)
        ]
        self.canvas.bind("<Configure>", self._on_configure)
        self._rebuild(force=True)
        self._schedule_tick(self.TICK_MS)

    def pause(self, milliseconds: int = 260):
        """Приостанавливает перерисовку фона (например, на время прокрутки)."""
        self._pause_until = max(
            self._pause_until, time.monotonic() + milliseconds / 1000.0)

    def _schedule_tick(self, delay_ms: int):
        if self._tick_job is not None:
            try:
                self.canvas.after_cancel(self._tick_job)
            except Exception:
                pass
        try:
            self._tick_job = self.canvas.after(max(1, int(delay_ms)),
                                               self._tick)
        except tk.TclError:
            self._tick_job = None

    def _on_configure(self, _event=None):
        try:
            if self._resize_job is not None:
                self.canvas.after_cancel(self._resize_job)
        except Exception:
            pass
        self._resize_job = self.canvas.after(160, self._resize)

    def _resize(self):
        self._resize_job = None
        self._rebuild()

    def _rebuild(self, force: bool = False):
        try:
            w = self.canvas.winfo_width()
            h = self.canvas.winfo_height()
        except tk.TclError:
            return
        if w < 80 or h < 80:
            w, h = 980, 680
        if not force and abs(w - self._w) < 4 and abs(h - self._h) < 4:
            return
        self._w, self._h = w, h

        canvas = self.canvas
        canvas.delete("scene")

        # Очень мягкий вертикальный градиент основы
        bands = self.BAND_COUNT
        for i in range(bands):
            y0 = int(h * i / bands)
            y1 = int(h * (i + 1) / bands) + 1
            canvas.create_rectangle(
                0, y0, w, y1,
                fill=mix("#070b14", "#0b1527", i / (bands - 1)),
                outline="", tags="scene",
            )

        # Кольца-градиенты для каждого пятна
        rings = []
        ring_count = self.RING_COUNT
        for orb_index, orb in enumerate(self._orbs):
            orb["base_r"] = orb["rf"] * min(w, h)
            base = mix("#070b14", "#0b1527", orb["fy"])
            for i in range(ring_count):
                radius = orb["base_r"] * (1 - i / ring_count * 0.955)
                power = ((i + 1) / ring_count) ** 2.1 * orb["intensity"]
                rings.append((radius, orb_index, mix(base, orb["color"], power)))
        rings.sort(key=lambda entry: entry[0], reverse=True)

        self._items = []
        for radius, orb_index, color in rings:
            item = canvas.create_oval(0, 0, 1, 1, fill=color, outline="",
                                      tags="scene")
            self._items.append((item, orb_index, radius))

        # Мелкие «пылинки», которые мерцают
        self._particles = []
        for i in range(self.PARTICLE_COUNT):
            fx = (i * 0.61803398875) % 1.0
            fy = (i * 0.38196601125 + 0.13) % 1.0
            phase = (i * 1.7) % (2 * math.pi)
            item = canvas.create_oval(0, 0, 0, 0, fill="#16233c", outline="",
                                      tags="scene")
            self._particles.append(
                [item, fx, fy, phase, 1.0 + (i % 3) * 0.55, -1])

    def _tick(self):
        self._tick_job = None
        try:
            if not self.canvas.winfo_exists():
                return
            visible = bool(self.canvas.winfo_viewable())
        except tk.TclError:
            return
        now = time.monotonic()
        if not visible or now < self._pause_until:
            # Не перерисовываем фон под прокруткой/в свёрнутом окне.
            self._last_time = now
            delay = self.TICK_MS
            if now < self._pause_until:
                delay = min(delay, max(15, int(
                    (self._pause_until - now) * 1000) + 8))
            self._schedule_tick(delay)
            return

        dt = min(max(now - self._last_time, 0.0), 0.12)
        self._last_time = now
        self._t += dt * 0.82
        w, h = self._w, self._h
        centers = []
        for orb in self._orbs:
            cx = (orb["fx"] + orb["ax"] * math.sin(
                self._t * orb["speed"] + orb["phase"])) * w
            cy = (orb["fy"] + orb["ay"] * math.cos(
                self._t * orb["speed"] * 0.8 + orb["phase"])) * h
            centers.append((cx, cy))

        started = time.perf_counter()
        coords = self.canvas.coords
        for item, orb_index, radius in self._items:
            cx, cy = centers[orb_index]
            coords(item, cx - radius, cy - radius,
                   cx + radius, cy + radius)

        for particle in self._particles:
            item, fx, fy, phase, base_radius, color_idx = particle
            twinkle = 0.5 + 0.5 * math.sin(self._t * 1.6 + phase)
            x = fx * w + 5 * math.sin(self._t * 0.5 + phase)
            y = fy * h + 4 * math.cos(self._t * 0.4 + phase)
            radius = base_radius * (0.8 + 0.4 * twinkle)
            coords(item, x - radius, y - radius,
                   x + radius, y + radius)
            bucket = min(4, max(0, int(twinkle * 5)))
            if bucket != color_idx:
                self.canvas.itemconfigure(
                    item, fill=self._particle_colors[bucket])
                particle[5] = bucket

        # Компенсируем время самой перерисовки, чтобы держать ~20 к/с.
        spent_ms = (time.perf_counter() - started) * 1000.0
        self._schedule_tick(max(15, self.TICK_MS - spent_ms))


class SmoothScrollableFrame(ctk.CTkScrollableFrame):
    """CTkScrollableFrame, объединяющий события колесика в один кадр.

    На Windows CTk прокручивает встроенный Canvas на каждое событие
    колесика. При быстром вращении события идут пачкой и каждая прокрутка
    перерисовывает все дочерние виджеты. Здесь дельты накапливаются и
    применяются одним шагом (не чаще ~120 раз/с), поэтому быстрая прокрутка
    не ставит очередь из десятков перерисовок.
    """

    def __init__(self, *args, **kwargs):
        self._wheel_pending = 0.0
        self._wheel_job = None
        self._wheel_alive = False
        super().__init__(*args, **kwargs)
        self._wheel_alive = True

    def _mouse_wheel_all(self, event):
        if not self._wheel_alive:
            return
        if not sys.platform.startswith("win"):
            super()._mouse_wheel_all(event)
            return
        try:
            if not self._check_if_valid_scroll(event.widget):
                return
        except Exception:
            return
        delta = getattr(event, "delta", 0)
        if not delta:
            return
        self._wheel_pending += -delta / 6.0
        if self._wheel_job is None:
            try:
                self._wheel_job = self.after(8, self._flush_wheel)
            except tk.TclError:
                self._wheel_job = None

    def _flush_wheel(self):
        self._wheel_job = None
        if not self._wheel_alive:
            return
        pixels = int(round(self._wheel_pending))
        self._wheel_pending -= pixels
        if not pixels:
            return
        try:
            if not self._parent_canvas.winfo_exists():
                return
            if self._parent_canvas.yview() != (0.0, 1.0):
                self._parent_canvas.yview("scroll", pixels, "units")
        except tk.TclError:
            return

    def destroy(self):
        self._wheel_alive = False
        job, self._wheel_job = self._wheel_job, None
        if job is not None:
            try:
                self.after_cancel(job)
            except Exception:
                pass
        try:
            super().destroy()
        except tk.TclError:
            pass


# ==========================================
# БЛОК 4. ПРИЛОЖЕНИЕ
# ==========================================
class PasswordManagerApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        self._vault_migrated_from = ensure_vault_location()
        self.title(f"Мой Менеджер Паролей {APP_VERSION}")
        self.geometry("980x680")
        self.minsize(860, 600)
        self.configure(fg_color="#0f1c36")
        self._app_icons = []
        self._apply_window_icon()

        self.master_password = ""
        self.entries = []

        # Служебное состояние анимаций
        self._last_activity = time.monotonic()
        self._scroll_anim_until = 0.0
        self._palette = None
        self._toast = None
        self._toast_token = 0
        self._switching = False
        self._search_job = None
        self._list_token = 0
        self._pulse_token = 0
        self._login_outer = None
        self._login_error_label = None
        self.pass_confirm_entry = None
        self._secret_clipboard_value = ""
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        # Живой фон (создаётся один раз и переживает смену экранов)
        self.bg_canvas = tk.Canvas(self, highlightthickness=0, bd=0, bg=BG)
        self.bg_canvas.place(x=0, y=0, relwidth=1, relheight=1)
        self.aurora = AuroraBackground(self.bg_canvas)

        try:
            self.attributes("-alpha", 0.0)
        except tk.TclError:
            pass

        self.show_login_screen()
        self._bind_shortcuts()
        self.after(120, self._fade_in_window)
        self.after(1000, self._watch_idle)

    # ---------- ОБЩИЕ АНИМАЦИИ И ХЕЛПЕРЫ ----------
    def _apply_window_icon(self, window=None):
        """Ставит фирменную иконку в заголовок окна, на панель задач и диалоги."""
        target = window if window is not None else self
        ico = resource_path("assets", "app.ico")
        applied = False
        if os.path.exists(ico):
            try:
                target.iconbitmap(ico)
                applied = True
            except tk.TclError:
                pass
        # Не даём CustomTkinter заменить иконку своей через 200 мс.
        try:
            target._iconbitmap_method_called = True
        except Exception:
            pass
        if applied:
            return
        icons = []
        for name in ("app_icon_32.png", "app_icon_64.png",
                     "app_icon_256.png"):
            path = resource_path("assets", name)
            if not os.path.exists(path):
                continue
            try:
                icons.append(tk.PhotoImage(master=target, file=path))
            except tk.TclError:
                pass
        if icons:
            try:
                target.iconphoto(True, *icons)
                if window is None:
                    self._app_icons = icons
            except tk.TclError:
                pass

    def _fade_in_window(self, step: int = 0, steps: int = 12):
        if not self.winfo_exists():
            return
        try:
            self.attributes("-alpha", ease_out(step / steps))
        except tk.TclError:
            return
        if step < steps:
            self.after(16, lambda: self._fade_in_window(step + 1, steps))

    def clear_window(self):
        """Удаляет всё содержимое, кроме живого фона."""
        self._pulse_token += 1
        self._list_token += 1
        if self._search_job is not None:
            try:
                self.after_cancel(self._search_job)
            except Exception:
                pass
            self._search_job = None
        for widget in self.winfo_children():
            if widget is self.bg_canvas:
                continue
            try:
                widget.destroy()
            except Exception:
                pass
        self._toast = None

    def _switch_screen(self, builder):
        """Плавно гасит окно, строит новый экран и проявляет его."""
        if self._switching:
            return
        self._switching = True

        def fade_out(step: int = 0, steps: int = 4):
            if not self.winfo_exists():
                return
            try:
                self.attributes("-alpha", 1 - ease_out(step / steps))
            except tk.TclError:
                pass
            if step < steps:
                self.after(16, lambda: fade_out(step + 1, steps))
            else:
                try:
                    self.clear_window()
                    builder()
                finally:
                    try:
                        self.attributes("-alpha", 0.0)
                    except tk.TclError:
                        pass
                    self.after(20, lambda: fade_in(0))

        def fade_in(step: int = 0, steps: int = 10):
            if not self.winfo_exists():
                return
            try:
                self.attributes("-alpha", ease_out(step / steps))
            except tk.TclError:
                pass
            if step < steps:
                self.after(18, lambda: fade_in(step + 1, steps))
            else:
                try:
                    self.attributes("-alpha", 1.0)
                except tk.TclError:
                    pass
                self._switching = False

        fade_out()

    def _animate_color(self, widget, target: str, attribute: str = "fg_color",
                       steps: int = 7, delay: int = 18):
        """Плавно перекрашивает виджет из текущего цвета в target."""
        if not widget.winfo_exists():
            return
        try:
            start = widget.cget(attribute)
        except Exception:
            return
        if not isinstance(start, str) or start == target:
            return
        token_attr = f"_{attribute}_token"
        token = getattr(widget, token_attr, 0) + 1
        setattr(widget, token_attr, token)

        def step(i: int = 1):
            if getattr(widget, token_attr, None) != token:
                return
            if not widget.winfo_exists():
                return
            color = mix(start, target, ease_out(i / steps))
            try:
                widget.configure(**{attribute: color})
            except tk.TclError:
                return
            if i < steps:
                widget.after(delay, lambda: step(i + 1))

        step()

    def _animate_progress(self, bar, target: float, steps: int = 8):
        start = bar.get()
        target = max(0.0, min(1.0, target))

        def step(i: int = 1):
            if not bar.winfo_exists():
                return
            bar.set(start + (target - start) * ease_out(i / steps))
            if i < steps:
                bar.after(16, lambda: step(i + 1))

        step()

    def _pointer_inside(self, widget) -> bool:
        try:
            x, y = self.winfo_pointerxy()
            under = self.winfo_containing(x, y)
        except tk.TclError:
            return False
        while under is not None:
            if under is widget:
                return True
            under = getattr(under, "master", None)
        return False

    def _bind_hover(self, card):
        """Подсветка карточки при наведении (без мерцания на дочерних виджетах)."""
        def enter(_event=None):
            if not card.winfo_exists() or \
                    time.monotonic() < self._scroll_anim_until:
                return
            self._animate_color(card, GLASS_HOVER, "fg_color", steps=6, delay=18)
            self._animate_color(card, BORDER_HOVER, "border_color", steps=6,
                                delay=18)

        def leave_later(_event=None):
            if time.monotonic() < self._scroll_anim_until:
                return
            self.after(35, leave)

        def leave():
            if not card.winfo_exists() or \
                    time.monotonic() < self._scroll_anim_until or \
                    self._pointer_inside(card):
                return
            self._animate_color(card, GLASS, "fg_color", steps=8, delay=20)
            self._animate_color(card, BORDER_SOFT, "border_color", steps=8,
                                delay=20)

        def all_widgets(widget):
            yield widget
            for child in widget.winfo_children():
                yield from all_widgets(child)

        for widget in all_widgets(card):
            try:
                widget.bind("<Enter>", enter, add="+")
                widget.bind("<Leave>", leave_later, add="+")
            except Exception:
                pass

    def _center_window(self, window, width: int, height: int):
        self.update_idletasks()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - width) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - height) // 2)
        window.geometry(f"{width}x{height}+{x}+{y}")

    def _safe_focus(self, widget, force: bool = False):
        try:
            if not widget.winfo_exists():
                return
            if force:
                widget.focus_force()
            else:
                widget.focus_set()
        except tk.TclError:
            pass

    def _safe_grab(self, window):
        try:
            if window.winfo_exists():
                window.grab_set()
        except tk.TclError:
            pass

    def _fade_toplevel_in(self, window, step: int = 0, steps: int = 10):
        try:
            if not window.winfo_exists():
                return
            window.attributes("-alpha", ease_out(step / steps))
        except tk.TclError:
            return
        if step < steps:
            window.after(16, lambda: self._fade_toplevel_in(window, step + 1,
                                                            steps))

    def _make_dialog(self, width: int, height: int, title: str):
        dialog = ctk.CTkToplevel(self)
        dialog.title(title)
        dialog.configure(fg_color=BG)
        self._apply_window_icon(dialog)
        dialog.resizable(False, False)
        dialog.transient(self)
        self._center_window(dialog, width, height)
        try:
            dialog.attributes("-alpha", 0.0)
        except tk.TclError:
            pass
        self._fade_toplevel_in(dialog)
        dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        dialog.after(90, lambda: self._safe_grab(dialog))
        return dialog

    def show_toast(self, text: str, icon: str = "✓", kind: str = "success",
                   action_text: str = None, action=None,
                   duration: int = 2600):
        """Всплывающее уведомление снизу окна (может иметь кнопку действия)."""
        if self._toast is not None:
            try:
                self._toast.destroy()
            except Exception:
                pass
        self._toast_token += 1
        token = self._toast_token

        border = {"success": "#2b6a54", "info": "#2b477f",
                  "error": "#7a2c38"}.get(kind, "#2b477f")
        color = {"success": SUCCESS, "info": ACCENT,
                 "error": DANGER}.get(kind, ACCENT)

        toast = ctk.CTkFrame(self, fg_color="#0e1a2d", corner_radius=14,
                             border_width=1, border_color=border)
        inner = ctk.CTkFrame(toast, fg_color="transparent")
        inner.pack(padx=18, pady=11)
        ctk.CTkLabel(inner, text=icon, font=(FONT, 13, "bold"),
                     text_color=color, width=18).pack(side="left")
        ctk.CTkLabel(inner, text=text, font=(FONT, 12),
                     text_color=TEXT).pack(side="left", padx=(4, 0))

        def dismiss():
            self._toast_token += 1
            try:
                toast.destroy()
            except Exception:
                pass
            if self._toast is toast:
                self._toast = None

        if action_text and action is not None:
            def invoke(_event=None):
                dismiss()
                try:
                    action()
                except Exception:
                    pass

            ctk.CTkButton(
                inner, text=action_text, width=92, height=28, corner_radius=9,
                font=(FONT, 11, "bold"), fg_color="#1d3a68",
                hover_color="#27497f", border_width=1, border_color="#2f5b9e",
                text_color="#dbe7ff", command=invoke,
            ).pack(side="left", padx=(12, 0))

        toast.place(relx=0.5, rely=1.0, anchor="s", y=70)
        toast.lift()
        self._toast = toast

        def slide(i: int = 0, steps: int = 12):
            if token != self._toast_token or not toast.winfo_exists():
                return
            offset = 70 - 96 * ease_out(i / steps)
            toast.place_configure(y=int(offset))
            if i < steps:
                self.after(16, lambda: slide(i + 1, steps))
            else:
                self.after(duration, lambda: hide(0))

        def hide(i: int = 0, steps: int = 10):
            if token != self._toast_token or not toast.winfo_exists():
                return
            offset = -26 + 96 * ease_out(i / steps)
            toast.place_configure(y=int(offset))
            if i < steps:
                self.after(16, lambda: hide(i + 1, steps))
            else:
                toast.destroy()
                if self._toast is toast:
                    self._toast = None

        slide()

    def _clear_clipboard_if(self, value: str):
        if not value:
            return
        if os.name == "nt":
            current = read_clipboard_text_native()
            if current == value:
                clear_clipboard_native()
                if self._secret_clipboard_value == value:
                    self._secret_clipboard_value = ""
            elif current is not None and self._secret_clipboard_value == value:
                self._secret_clipboard_value = ""
            return
        try:
            if self.clipboard_get() == value:
                self.clipboard_clear()
        except tk.TclError:
            pass
        if self._secret_clipboard_value == value:
            self._secret_clipboard_value = ""

    def _copy_secret(self, text: str) -> bool:
        """Копирует пароль в буфер, не попадая в историю Windows, и планирует очистку."""
        if not text:
            return False
        if os.name == "nt":
            if not copy_to_clipboard_private(text):
                return False
        else:
            try:
                self.clipboard_clear()
                self.clipboard_append(text)
                self.update_idletasks()
            except tk.TclError:
                return False
        self._secret_clipboard_value = text
        self.after(CLIPBOARD_CLEAR_SECONDS * 1000,
                   lambda: self._clear_clipboard_if(text))
        return True

    def _on_close(self):
        secret = getattr(self, "_secret_clipboard_value", "")
        if secret:
            self._clear_clipboard_if(secret)
        try:
            self.destroy()
        except tk.TclError:
            pass

    # ---------- КОМАНДЫ, ГОРЯЧИЕ КЛАВИШИ И АВТОБЛОКИРОВКА ----------
    def _bind_shortcuts(self):
        bindings = {
            "<Control-f>": self._shortcut_search,
            "<Control-F>": self._shortcut_search,
            "<Control-n>": self._shortcut_add,
            "<Control-N>": self._shortcut_add,
            "<Control-g>": self._shortcut_generator,
            "<Control-G>": self._shortcut_generator,
            "<Control-k>": self._shortcut_palette,
            "<Control-K>": self._shortcut_palette,
            "<Control-l>": self._shortcut_lock,
            "<Control-L>": self._shortcut_lock,
            "<Escape>": self._shortcut_escape,
            "<Unmap>": self._on_unmap,
        }
        for sequence, handler in bindings.items():
            try:
                self.bind(sequence, handler)
            except tk.TclError:
                pass
        for sequence in ("<KeyPress>", "<ButtonPress>"):
            try:
                self.bind_all(sequence, self._mark_activity, add="+")
            except tk.TclError:
                pass
        # Регистрируется раньше обработчиков прокрутки, поэтому фон успевает
        # поставиться на паузу до перерисовки списка.
        try:
            self.bind_all("<MouseWheel>", self._on_wheel_activity, add="+")
        except tk.TclError:
            pass

    def _dialog_is_open(self) -> bool:
        try:
            if self.grab_current() is not None:
                return True
        except tk.TclError:
            pass
        for widget in self.winfo_children():
            if isinstance(widget, ctk.CTkToplevel):
                try:
                    if widget.winfo_exists():
                        return True
                except tk.TclError:
                    continue
        return False

    def _shortcut_search(self, _event=None):
        if not self.master_password:
            return "break"
        self._focus_search()
        return "break"

    def _focus_search(self):
        if hasattr(self, "search_entry") and self.search_entry.winfo_exists():
            self._safe_focus(self.search_entry)
            try:
                self.search_entry.select_range(0, "end")
                self.search_entry.icursor("end")
            except Exception:
                pass

    def _shortcut_add(self, _event=None):
        if self.master_password and not self._dialog_is_open():
            self.open_add_dialog()
        return "break"

    def _shortcut_generator(self, _event=None):
        if self.master_password and not self._dialog_is_open():
            self.open_password_generator()
        return "break"

    def _shortcut_palette(self, _event=None):
        if self.master_password:
            self.open_command_palette()
        return "break"

    def _shortcut_lock(self, _event=None):
        if self.master_password:
            self.lock_vault()
        return "break"

    def _shortcut_escape(self, _event=None):
        if not self.master_password:
            return None
        if hasattr(self, "search_entry") and self.search_entry.winfo_exists() \
                and self.search_entry.get():
            self.search_entry.delete(0, "end")
            self._apply_search()
            return "break"
        return None

    def _mark_activity(self, _event=None):
        self._last_activity = time.monotonic()

    def _on_wheel_activity(self, _event=None):
        now = time.monotonic()
        self._last_activity = now
        self._scroll_anim_until = now + 0.26
        aurora = getattr(self, "aurora", None)
        if aurora is not None:
            aurora.pause(260)

    def _watch_idle(self):
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        if self.master_password and not self._switching and \
                time.monotonic() - self._last_activity >= IDLE_LOCK_SECONDS:
            self._auto_lock()
        self.after(1000, self._watch_idle)

    def _auto_lock(self):
        self.lock_vault()
        self.after(650, self._notify_auto_lock)

    def _notify_auto_lock(self):
        if not self.master_password:
            self.show_toast("Сейф заблокирован из-за неактивности",
                            icon="🔒", kind="info")

    def _on_unmap(self, event=None):
        if event is not None and event.widget is not self:
            return
        try:
            if self.state() != "iconic" or not self.master_password:
                return
        except tk.TclError:
            return
        self.after(200, self._lock_if_unlocked)

    def _lock_if_unlocked(self):
        if self.master_password and not self._switching:
            self.lock_vault()

    # ---------- ЭКРАН ВХОДА / СОЗДАНИЯ МАСТЕР-ПАРОЛЯ ----------
    def show_login_screen(self):
        is_new = not os.path.exists(VAULT_FILE)
        token = self._pulse_token
        self.pass_confirm_entry = None

        outer = ctk.CTkFrame(self, fg_color=GLASS, corner_radius=24,
                             border_width=1, border_color="#2c4a7f",
                             bg_color="#0f1c36")
        outer.place(relx=0.5, rely=0.5, anchor="center", y=30)
        self._login_outer = outer

        card = outer

        badge = ctk.CTkFrame(card, width=68, height=68, corner_radius=22,
                             fg_color="#152546", border_width=1,
                             border_color="#2b477f")
        badge.pack(pady=(34, 18))
        badge.pack_propagate(False)
        ctk.CTkLabel(badge, text="🛡", font=(EMOJI_FONT, 28)).place(
            relx=0.5, rely=0.5, anchor="center")

        title = "Добро пожаловать" if is_new else "С возвращением"
        ctk.CTkLabel(card, text=title, font=(FONT, 26, "bold"),
                     text_color=TEXT).pack(pady=(0, 8))

        subtitle = (
            f"Придумайте мастер-пароль (минимум {MIN_MASTER_PASSWORD_LENGTH} символов) — он защитит ваши данные."
            if is_new
            else "Введите мастер-пароль, чтобы открыть сейф."
        )
        ctk.CTkLabel(card, text=subtitle, font=(FONT, 12), text_color=MUTED,
                     wraplength=330, justify="center").pack(
            padx=44, pady=(0, 22))

        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack()

        self.pass_entry = ctk.CTkEntry(
            row, width=286, height=46, corner_radius=13,
            fg_color=GLASS_DEEP, border_width=1, border_color="#24365a",
            placeholder_text="Мастер-пароль", placeholder_text_color=MUTED,
            show="*", font=(FONT, 14), text_color=TEXT,
        )
        self.pass_entry.pack(side="left")
        self.pass_entry.bind("<Return>", lambda _e: self.unlock_vault())

        def toggle_visibility():
            entries = [self.pass_entry]
            if self.pass_confirm_entry is not None:
                entries.append(self.pass_confirm_entry)
            if self.pass_entry.cget("show") == "":
                for entry in entries:
                    entry.configure(show="*")
                eye_button.configure(text="👁")
            else:
                for entry in entries:
                    entry.configure(show="")
                eye_button.configure(text="🙈")

        eye_button = ctk.CTkButton(
            row, text="👁", width=46, height=46, corner_radius=13,
            fg_color="#142138", hover_color="#1c2e4f", border_width=1,
            border_color="#24365a", font=(EMOJI_FONT, 15),
            command=toggle_visibility,
        )
        eye_button.pack(side="left", padx=(8, 0))

        if is_new:
            confirm_row = ctk.CTkFrame(card, fg_color="transparent")
            confirm_row.pack(pady=(10, 0))
            self.pass_confirm_entry = ctk.CTkEntry(
                confirm_row, width=340, height=46, corner_radius=13,
                fg_color=GLASS_DEEP, border_width=1, border_color="#24365a",
                placeholder_text="Повторите мастер-пароль",
                placeholder_text_color=MUTED, show="*",
                font=(FONT, 14), text_color=TEXT,
            )
            self.pass_confirm_entry.pack(side="left")
            self.pass_confirm_entry.bind(
                "<Return>", lambda _e: self.unlock_vault())

        self._login_error_label = ctk.CTkLabel(
            card, text="", font=(FONT, 11), text_color=DANGER,
            wraplength=330,
        )
        self._login_error_label.pack(pady=(8, 0))

        button_text = "Создать хранилище" if is_new else "Войти"
        ctk.CTkButton(
            card, text=button_text, width=340, height=46, corner_radius=13,
            font=(FONT, 13, "bold"), fg_color=ACCENT, hover_color=ACCENT_HOVER,
            text_color="#ffffff", command=self.unlock_vault,
        ).pack(pady=(10, 12))

        hint = (
            "Пароль нельзя восстановить — сохраните его в надёжном месте."
            if is_new
            else "Файл vault.dat расшифровывается только на этом устройстве."
        )
        ctk.CTkLabel(card, text=hint, font=(FONT, 10), text_color="#65769a",
                     wraplength=330, justify="center").pack(
            padx=40, pady=(0, 10))
        ctk.CTkLabel(card, text=f"{APP_NAME} {APP_VERSION}",
                     font=(FONT, 9), text_color="#4d5f82").pack(
            pady=(0, 20))

        self.pass_entry.bind(
            "<KeyPress>", lambda _e: self._login_error_label.configure(text=""))
        if self.pass_confirm_entry is not None:
            self.pass_confirm_entry.bind(
                "<KeyPress>",
                lambda _e: self._login_error_label.configure(text=""))

        # Появление карточки снизу
        def entrance(i: int = 0, steps: int = 10):
            if not outer.winfo_exists():
                return
            outer.place_configure(y=int(30 * (1 - ease_out(i / steps))))
            if i < steps:
                self.after(18, lambda: entrance(i + 1, steps))

        entrance()
        self.after(70, lambda: self._pulse_login_border(outer, token, 0.0))
        self.after(160, lambda: self._safe_focus(self.pass_entry))

    def _pulse_login_border(self, outer, token: int, phase: float):
        if token != self._pulse_token or not outer.winfo_exists():
            return
        wave = 0.5 + 0.5 * math.sin(phase)
        try:
            outer.configure(border_color=mix("#2c4a7f", ACCENT, wave * 0.6))
        except tk.TclError:
            return
        self.after(70, lambda: self._pulse_login_border(outer, token,
                                                        phase + 0.22))

    def _login_error(self, message: str):
        if self._login_error_label is not None and \
                self._login_error_label.winfo_exists():
            self._login_error_label.configure(text=message)

    def _shake_login(self, offsets=(0, -9, 9, -7, 7, -3, 3, 0), index: int = 0):
        outer = self._login_outer
        if outer is None or not outer.winfo_exists():
            return
        outer.place_configure(x=offsets[index])
        if index < len(offsets) - 1:
            self.after(30, lambda: self._shake_login(offsets, index + 1))

    def unlock_vault(self):
        if self._switching:
            return
        is_new = not os.path.exists(VAULT_FILE)
        pwd = self.pass_entry.get()
        if is_new:
            if len(pwd) < MIN_MASTER_PASSWORD_LENGTH:
                self._login_error(
                    f"Мастер-пароль должен быть не короче {MIN_MASTER_PASSWORD_LENGTH} символов")
                self._shake_login()
                return
            confirm = (self.pass_confirm_entry.get()
                       if self.pass_confirm_entry is not None else "")
            if pwd != confirm:
                self._login_error("Пароли не совпадают")
                self._shake_login()
                return
        elif not pwd:
            self._login_error("Введите мастер-пароль")
            self._shake_login()
            return

        try:
            self.entries, source = load_vault_ex(pwd)
        except InvalidToken:
            self._login_error("Неверный мастер-пароль")
            self._shake_login()
            return
        except VaultError as exc:
            self._login_error(str(exc) or "Файл хранилища повреждён")
            self._shake_login()
            return
        except Exception:
            self._login_error("Не удалось открыть хранилище")
            self._shake_login()
            return

        self.master_password = pwd
        self._last_activity = time.monotonic()
        try:
            if source == "backup" and os.path.exists(VAULT_FILE):
                # Повреждённый основной файл убираем в сторону, чтобы не затереть .bak
                os.replace(VAULT_FILE, VAULT_FILE + ".corrupt")
            if not os.path.exists(VAULT_FILE) or source == "backup":
                save_vault(self.entries, self.master_password)
        except Exception:
            self.master_password = ""
            self.entries = []
            self._login_error("Не удалось сохранить файл хранилища")
            self._shake_login()
            return

        restored = source == "backup"
        migrated_from = getattr(self, "_vault_migrated_from", None)
        self._vault_migrated_from = None
        self._switch_screen(self.show_main_screen)
        if restored:
            self.after(700, lambda: self.show_toast(
                "Хранилище восстановлено из резервной копии",
                icon="♻", kind="info"))
        elif migrated_from:
            self.after(700, lambda: self.show_toast(
                "Хранилище перенесено в папку данных приложения",
                icon="📁", kind="info"))

    def lock_vault(self):
        self.master_password = ""
        self.entries = []
        self._palette = None
        self._toast_token += 1
        self._switch_screen(self.show_login_screen)

    # ---------- ОСНОВНОЙ ЭКРАН ----------
    def show_main_screen(self):
        self._search_job = None

        bar = ctk.CTkFrame(self, fg_color=GLASS, corner_radius=20,
                           border_width=1, border_color=BORDER_SOFT)
        bar.pack(fill="x", padx=26, pady=(24, 10))
        bar.grid_columnconfigure(2, weight=1)

        badge = ctk.CTkFrame(bar, width=44, height=44, corner_radius=14,
                             fg_color="#16264a", border_width=1,
                             border_color="#2c4a8f")
        badge.grid(row=0, column=0, rowspan=2, padx=(16, 12), pady=14)
        badge.grid_propagate(False)
        ctk.CTkLabel(badge, text="🔐", font=(EMOJI_FONT, 19)).place(
            relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(bar, text="Хранилище", font=(FONT, 17, "bold"),
                     text_color=TEXT, anchor="w").grid(
            row=0, column=1, sticky="w", pady=(13, 0))
        self.count_label = ctk.CTkLabel(bar, text="", font=(FONT, 11),
                                        text_color=MUTED, anchor="w")
        self.count_label.grid(row=1, column=1, sticky="w", pady=(0, 13))

        self.search_entry = ctk.CTkEntry(
            bar, width=180, height=38,
            corner_radius=12, fg_color=GLASS_DEEP, border_width=1,
            border_color="#24365a", placeholder_text="🔍  Поиск",
            placeholder_text_color=MUTED, font=(FONT, 13), text_color=TEXT,
        )
        self.search_entry.grid(row=0, column=2, rowspan=2, sticky="ew",
                               padx=(16, 12), pady=18)
        self.search_entry.bind("<KeyRelease>", self._on_search_change)

        gen_btn = ctk.CTkButton(
            bar, text="Генератор", width=112, height=38, corner_radius=12,
            font=(FONT, 12), fg_color="#152138", hover_color="#1d2d4e",
            border_width=1, border_color="#233455", text_color=TEXT,
            command=self.open_password_generator,
        )
        gen_btn.grid(row=0, column=3, rowspan=2, padx=(0, 8), pady=18)

        add_btn = ctk.CTkButton(
            bar, text="+ Добавить", width=132, height=38, corner_radius=12,
            font=(FONT, 12, "bold"), fg_color=ACCENT,
            hover_color=ACCENT_HOVER, text_color="#ffffff",
            command=self.open_add_dialog,
        )
        add_btn.grid(row=0, column=4, rowspan=2, padx=(0, 8), pady=18)

        palette_btn = ctk.CTkButton(
            bar, text="Ctrl+K", width=62, height=38, corner_radius=12,
            font=(FONT, 10), fg_color="#152138", hover_color="#1d2d4e",
            border_width=1, border_color="#233455", text_color=TEXT,
            command=self.open_command_palette,
        )
        palette_btn.grid(row=0, column=5, rowspan=2, padx=(0, 8), pady=18)

        lock_btn = ctk.CTkButton(
            bar, text="🔒", width=40, height=38, corner_radius=12,
            font=(EMOJI_FONT, 14), fg_color="#152138", hover_color="#2a1620",
            border_width=1, border_color="#233455", text_color=TEXT,
            command=self.lock_vault,
        )
        lock_btn.grid(row=0, column=6, rowspan=2, padx=(0, 16), pady=18)

        self.scroll_frame = SmoothScrollableFrame(
            self, fg_color=BG_SOFT, corner_radius=22, border_width=1,
            border_color="#182642", scrollbar_fg_color=BG_SOFT,
            scrollbar_button_color="#233458",
            scrollbar_button_hover_color="#31497c",
        )
        self.scroll_frame.pack(fill="both", expand=True, padx=26,
                               pady=(0, 24))

        self._animate_color(bar, BORDER, "border_color", steps=8, delay=24)
        self.refresh_list(animate=True)
        self.after(120, self._fade_in_search)

    def _fade_in_search(self):
        # Мягкое «проявление» панели поиска после смены экрана
        try:
            if self.search_entry.winfo_exists():
                self._animate_color(self.search_entry, BORDER, "border_color",
                                    steps=6, delay=20)
        except Exception:
            pass

    def _on_search_change(self, *_args):
        if self._search_job is not None:
            try:
                self.after_cancel(self._search_job)
            except Exception:
                pass
        self._search_job = self.after(130, self._apply_search)

    def _apply_search(self):
        self._search_job = None
        self.refresh_list(animate=False)
        try:
            self.scroll_frame._parent_canvas.yview_moveto(0)
        except Exception:
            pass

    def _update_count(self, total: int):
        if self.count_label is not None and self.count_label.winfo_exists():
            word = plural_ru(total, "запись", "записи", "записей")
            self.count_label.configure(text=f"{total} {word}")

    def refresh_list(self, animate: bool = False):
        if not hasattr(self, "scroll_frame") or \
                not self.scroll_frame.winfo_exists():
            return
        self._list_token += 1
        token = self._list_token

        for widget in self.scroll_frame.winfo_children():
            try:
                widget.destroy()
            except Exception:
                pass

        query = ""
        if hasattr(self, "search_entry") and self.search_entry.winfo_exists():
            query = self.search_entry.get().strip().lower()

        matches = []
        for index, item in enumerate(self.entries):
            service = str(item.get("service", ""))
            login = str(item.get("login", ""))
            if query and query not in service.lower() and \
                    query not in login.lower():
                continue
            matches.append((index, item))

        self._update_count(len(self.entries))

        if not matches:
            self._render_empty_state(query, token)
            return

        for position, (index, item) in enumerate(matches):
            delay = min(position, 8) * 35 if animate else 0
            self.after(
                delay,
                lambda i=index, it=item, t=token, a=animate:
                self._render_card(i, it, t, a),
            )

    def _render_empty_state(self, query: str, token: int):
        if token != self._list_token or not self.scroll_frame.winfo_exists():
            return
        wrap = ctk.CTkFrame(self.scroll_frame, fg_color="transparent")
        wrap.pack(pady=70)

        if query:
            icon, title = "🔍", "Ничего не найдено"
            hint = "Попробуйте изменить запрос или очистите поиск."
        else:
            icon, title = "🔐", "Пока ни одной записи"
            hint = "Нажмите «Добавить», чтобы сохранить первый пароль."

        ctk.CTkLabel(wrap, text=icon, font=(EMOJI_FONT, 42)).pack()
        ctk.CTkLabel(wrap, text=title, font=(FONT, 18, "bold"),
                     text_color=TEXT).pack(pady=(8, 4))
        ctk.CTkLabel(wrap, text=hint, font=(FONT, 12), text_color=MUTED,
                     wraplength=340, justify="center").pack()

        if not query:
            ctk.CTkButton(
                wrap, text="+ Добавить первую запись", height=38, width=210,
                corner_radius=12, font=(FONT, 12, "bold"), fg_color=ACCENT,
                hover_color=ACCENT_HOVER, text_color="#ffffff",
                command=self.open_add_dialog,
            ).pack(pady=(18, 0))

    def _service_color(self, service: str) -> str:
        if not service:
            return SERVICE_COLORS[0]
        return SERVICE_COLORS[sum(ord(ch) for ch in service) % len(SERVICE_COLORS)]

    def _render_card(self, index: int, item: dict, token: int,
                     animate: bool):
        if token != self._list_token or not self.scroll_frame.winfo_exists():
            return

        card = ctk.CTkFrame(
            self.scroll_frame, fg_color=GLASS, corner_radius=16,
            border_width=1,
            border_color=GLASS if animate else BORDER_SOFT,
        )
        card.pack(fill="x", padx=12, pady=5)

        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=14, pady=12)

        service = str(item.get("service", "Без названия"))
        login = str(item.get("login", "")).strip()

        icon = ctk.CTkFrame(inner, width=42, height=42, corner_radius=13,
                            fg_color=self._service_color(service))
        icon.pack(side="left")
        icon.pack_propagate(False)
        ctk.CTkLabel(icon, text=service[:1].upper(),
                     font=(FONT, 17, "bold"), text_color="#ffffff").place(
            relx=0.5, rely=0.5, anchor="center")

        text_block = ctk.CTkFrame(inner, fg_color="transparent")
        text_block.pack(side="left", padx=(12, 8), fill="x", expand=True)
        ctk.CTkLabel(text_block, text=service, font=(FONT, 14, "bold"),
                     text_color=TEXT, anchor="w").pack(fill="x")
        sub = f"{login or 'без логина'}   •   ••••••••••"
        ctk.CTkLabel(text_block, text=sub, font=(FONT, 11),
                     text_color=MUTED, anchor="w").pack(fill="x", pady=(2, 0))

        delete_btn = ctk.CTkButton(
            inner, text="Удалить", width=80, height=32, corner_radius=10,
            font=(FONT, 11), fg_color="transparent", hover_color="#2a1620",
            text_color="#ff8a96", command=lambda i=index: self.delete_entry(i),
        )
        delete_btn.pack(side="right")

        copy_btn = ctk.CTkButton(
            inner, text="Копировать", width=110, height=32, corner_radius=10,
            font=(FONT, 11), fg_color="#172544", hover_color="#20345f",
            border_width=1, border_color="#28406d", text_color="#cfe0ff",
            command=lambda p=item.get("password", ""):
            self.copy_password(p),
        )
        copy_btn.pack(side="right", padx=(8, 8))

        self._bind_hover(card)

        if animate:
            self._animate_color(card, BORDER_SOFT, "border_color", steps=10,
                                delay=26)

    def copy_password(self, password: str):
        if not password:
            self.show_toast("В записи нет пароля", icon="!", kind="error")
            return
        if not self._copy_secret(password):
            self.show_toast("Не удалось скопировать — буфер обмена занят",
                            icon="!", kind="error")
            return
        self.show_toast(
            f"Пароль скопирован — буфер очистится через {CLIPBOARD_CLEAR_SECONDS} секунд")

    def delete_entry(self, index: int):
        if not 0 <= index < len(self.entries):
            return
        item = self.entries.pop(index)
        service = str(item.get("service", "запись"))
        try:
            save_vault(self.entries, self.master_password)
        except Exception:
            self.entries.insert(index, item)
            self.show_toast("Не удалось сохранить изменения", icon="!",
                            kind="error")
            return
        self.refresh_list(animate=False)
        self.show_toast(f"«{service}» удалена", icon="🗑", kind="info",
                        action_text="Отменить", duration=6500,
                        action=lambda: self.restore_entry(index, item))

    def restore_entry(self, index: int, item: dict):
        if not self.master_password:
            return
        position = max(0, min(index, len(self.entries)))
        self.entries.insert(position, item)
        try:
            save_vault(self.entries, self.master_password)
        except Exception:
            self.entries.pop(position)
            self.show_toast("Не удалось восстановить запись", icon="!",
                            kind="error")
            return
        self.refresh_list(animate=True)
        self.show_toast("Запись восстановлена", icon="✓")

    def confirm_dialog(self, title: str, message: str,
                       confirm_text: str = "Удалить") -> bool:
        dialog = self._make_dialog(420, 232, "Подтверждение")
        result = {"ok": False}

        box = ctk.CTkFrame(dialog, fg_color=GLASS, corner_radius=20,
                           border_width=1, border_color=BORDER_SOFT)
        box.pack(fill="both", expand=True, padx=18, pady=18)
        ctk.CTkLabel(box, text=title, font=(FONT, 18, "bold"),
                     text_color=TEXT).pack(pady=(24, 8), padx=24)
        ctk.CTkLabel(box, text=message, font=(FONT, 12), text_color=MUTED,
                     wraplength=330, justify="center").pack(padx=24)

        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(pady=(20, 20))

        ctk.CTkButton(row, text="Отмена", width=120, height=38,
                      corner_radius=11, font=(FONT, 12), fg_color="#182642",
                      hover_color="#22345a", text_color=TEXT,
                      command=dialog.destroy).pack(side="left", padx=6)

        def accept(_event=None):
            result["ok"] = True
            dialog.destroy()

        ctk.CTkButton(row, text=confirm_text, width=140, height=38,
                      corner_radius=11, font=(FONT, 12, "bold"),
                      fg_color=DANGER, hover_color=DANGER_HOVER,
                      text_color="#ffffff", command=accept).pack(
            side="left", padx=6)

        dialog.bind("<Return>", accept)
        dialog.after(140, lambda: self._safe_focus(dialog, force=True))
        self.wait_window(dialog)
        return result["ok"]

    # ---------- КОМАНДНАЯ ПАЛИТРА (Ctrl+K) ----------
    def open_command_palette(self):
        if not self.master_password:
            return
        if self._palette is not None:
            try:
                if self._palette.winfo_exists():
                    self._safe_focus(self._palette.palette_entry, force=True)
                    return
            except tk.TclError:
                pass
            self._palette = None
        if self._dialog_is_open():
            return

        dialog = self._make_dialog(560, 520, "Команды")
        self._palette = dialog

        def forget(event=None):
            if event is not None and event.widget is not dialog:
                return
            if self._palette is dialog:
                self._palette = None

        dialog.bind("<Destroy>", forget)

        try:
            x = self.winfo_rootx() + max(0, (self.winfo_width() - 560) // 2)
            y = self.winfo_rooty() + 70
            dialog.geometry(f"560x520+{x}+{y}")
        except tk.TclError:
            pass

        box = ctk.CTkFrame(dialog, fg_color=GLASS, corner_radius=20,
                           border_width=1, border_color=BORDER)
        box.pack(fill="both", expand=True, padx=16, pady=16)

        head = ctk.CTkFrame(box, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(14, 0))
        ctk.CTkLabel(head, text="КОМАНДЫ", font=(FONT, 9, "bold"),
                     text_color="#65769a", anchor="w").pack(side="left")
        ctk.CTkLabel(head, text="↑ ↓ — выбор   ·   Enter — запуск",
                     font=(FONT, 9), text_color="#65769a",
                     anchor="e").pack(side="right")

        search_var = tk.StringVar()
        palette_entry = ctk.CTkEntry(
            box, height=44, corner_radius=12, fg_color=GLASS_DEEP,
            border_width=1, border_color="#24365a", font=(FONT, 14),
            text_color=TEXT, placeholder_text="Что сделать?",
            placeholder_text_color="#5d6e90", textvariable=search_var,
        )
        palette_entry.pack(fill="x", padx=16, pady=(10, 12))
        dialog.palette_entry = palette_entry

        list_frame = SmoothScrollableFrame(
            box, fg_color="transparent", scrollbar_fg_color="transparent",
            scrollbar_button_color="#233458",
            scrollbar_button_hover_color="#31497c",
        )
        list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 12))

        actions = [
            ("＋", "Добавить запись", "Ctrl+N", self.open_add_dialog),
            ("✨", "Генератор паролей", "Ctrl+G",
             self.open_password_generator),
            ("🔍", "Перейти к поиску", "Ctrl+F", self._focus_search),
            ("🔒", "Заблокировать сейф", "Ctrl+L", self.lock_vault),
        ]
        for entry in self.entries:
            service = str(entry.get("service", "Запись"))
            login = str(entry.get("login", "")).strip()
            actions.append((
                "🔑", f"Скопировать пароль · {service}",
                login or "пароль",
                lambda p=entry.get("password", ""): self.copy_password(p),
            ))

        state = {"selected": 0, "rows": []}

        def close():
            try:
                dialog.destroy()
            except Exception:
                pass
            if self._palette is dialog:
                self._palette = None

        def run(action):
            close()
            action()

        def select(index):
            rows = state["rows"]
            if not rows:
                return
            index = max(0, min(index, len(rows) - 1))
            state["selected"] = index
            for i, (row, _action) in enumerate(rows):
                if i == index:
                    self._animate_color(row, "#1d3157", "fg_color",
                                        steps=4, delay=14)
                    try:
                        row.configure(border_color=BORDER_HOVER)
                    except tk.TclError:
                        pass
                else:
                    self._animate_color(row, GLASS_DEEP, "fg_color",
                                        steps=4, delay=14)
                    try:
                        row.configure(border_color=BORDER_SOFT)
                    except tk.TclError:
                        pass

        def render(*_args):
            if not dialog.winfo_exists():
                return
            query = search_var.get().strip().lower()
            for widget in list_frame.winfo_children():
                try:
                    widget.destroy()
                except Exception:
                    pass
            state["rows"] = []

            visible = [
                action for action in actions
                if not query or query in action[1].lower()
                or query in str(action[2]).lower()
            ]
            if not visible:
                ctk.CTkLabel(list_frame, text="Ничего не найдено",
                             font=(FONT, 12), text_color=MUTED).pack(pady=28)
                return

            for i, (icon, title, hint, action) in enumerate(visible):
                row = ctk.CTkFrame(
                    list_frame, fg_color=GLASS_DEEP, corner_radius=12,
                    border_width=1, border_color=BORDER_SOFT,
                )
                row.pack(fill="x", padx=4, pady=3)
                inner = ctk.CTkFrame(row, fg_color="transparent")
                inner.pack(fill="x", padx=12, pady=8)
                ctk.CTkLabel(inner, text=icon, font=(EMOJI_FONT, 13),
                             width=24, text_color=TEXT).pack(side="left")
                ctk.CTkLabel(inner, text=title, font=(FONT, 12),
                             text_color=TEXT, anchor="w").pack(
                    side="left", padx=(8, 6), fill="x", expand=True)
                ctk.CTkLabel(inner, text=hint, font=(FONT, 9),
                             text_color=MUTED, anchor="e").pack(side="right")

                for widget in (row, inner, *inner.winfo_children()):
                    widget.bind("<Button-1>", lambda _e, a=action: run(a))
                    widget.bind("<Enter>", lambda _e, idx=i: select(idx))
                    try:
                        widget.configure(cursor="hand2")
                    except Exception:
                        pass

                state["rows"].append((row, action))

            state["selected"] = 0
            select(0)

        def on_key(event):
            key = event.keysym
            if key == "Down":
                select(state["selected"] + 1)
                return "break"
            if key == "Up":
                select(state["selected"] - 1)
                return "break"
            if key == "Return":
                rows = state["rows"]
                if rows:
                    run(rows[state["selected"]][1])
                return "break"
            return None

        palette_entry.bind("<KeyPress>", on_key)
        palette_entry.bind("<KeyRelease>", render)
        render()
        dialog.after(160, lambda: self._safe_focus(palette_entry, force=True))

    # ---------- ОКНО ДОБАВЛЕНИЯ НОВОЙ ЗАПИСИ ----------
    def open_add_dialog(self):
        dialog = self._make_dialog(480, 640, "Новая запись")
        inner = ctk.CTkFrame(dialog, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        head = ctk.CTkFrame(inner, fg_color="transparent")
        head.pack(fill="x")
        badge = ctk.CTkFrame(head, width=46, height=46, corner_radius=15,
                             fg_color="#172647", border_width=1,
                             border_color="#2b477f")
        badge.pack(side="left")
        badge.pack_propagate(False)
        ctk.CTkLabel(badge, text="🔑", font=(EMOJI_FONT, 18)).place(
            relx=0.5, rely=0.5, anchor="center")

        titles = ctk.CTkFrame(head, fg_color="transparent")
        titles.pack(side="left", padx=(12, 0))
        ctk.CTkLabel(titles, text="Новая запись", font=(FONT, 20, "bold"),
                     text_color=TEXT, anchor="w").pack(fill="x")
        ctk.CTkLabel(titles, text="Сервис, логин и надёжный пароль.",
                     font=(FONT, 11), text_color=MUTED, anchor="w").pack(
            fill="x")

        def field_label(text: str):
            ctk.CTkLabel(inner, text=text, font=(FONT, 9, "bold"),
                         text_color="#65769a", anchor="w").pack(
                fill="x", pady=(15, 4))

        def make_entry(placeholder: str = ""):
            entry = ctk.CTkEntry(
                inner, height=42, corner_radius=12, fg_color=GLASS_DEEP,
                border_width=1, border_color="#24365a", font=(FONT, 13),
                text_color=TEXT, placeholder_text=placeholder,
                placeholder_text_color="#5d6e90",
            )
            entry.pack(fill="x")
            return entry

        field_label("СЕРВИС / САЙТ")
        service_entry = make_entry("Например: ВКонтакте или 1С")

        field_label("ЛОГИН / EMAIL")
        login_entry = make_entry("you@example.com")

        field_label("ПАРОЛЬ")
        pwd_row = ctk.CTkFrame(inner, fg_color="transparent")
        pwd_row.pack(fill="x")
        pwd_entry = ctk.CTkEntry(
            pwd_row, height=42, corner_radius=12, fg_color=GLASS_DEEP,
            border_width=1, border_color="#24365a", font=(MONO, 13),
            text_color=TEXT, show="*", placeholder_text="Пароль",
            placeholder_text_color="#5d6e90",
        )
        pwd_entry.pack(side="left", fill="x", expand=True)

        def toggle_password():
            if pwd_entry.cget("show") == "":
                pwd_entry.configure(show="*")
                eye.configure(text="👁")
            else:
                pwd_entry.configure(show="")
                eye.configure(text="🙈")

        eye = ctk.CTkButton(
            pwd_row, text="👁", width=44, height=42, corner_radius=12,
            fg_color="#142138", hover_color="#1c2e4f", border_width=1,
            border_color="#24365a", font=(EMOJI_FONT, 14),
            command=toggle_password,
        )
        eye.pack(side="left", padx=(8, 0))

        strength_head = ctk.CTkFrame(inner, fg_color="transparent")
        strength_head.pack(fill="x", pady=(9, 0))
        ctk.CTkLabel(strength_head, text="Надёжность", font=(FONT, 10),
                     text_color=MUTED, anchor="w").pack(side="left")
        strength_value = ctk.CTkLabel(strength_head, text="—",
                                      font=(FONT, 10, "bold"),
                                      text_color=MUTED, anchor="e")
        strength_value.pack(side="right")

        strength_bar = ctk.CTkProgressBar(
            inner, height=6, corner_radius=3, fg_color="#17233c",
            progress_color=DANGER,
        )
        strength_bar.pack(fill="x", pady=(6, 0))
        strength_bar.set(0)

        def update_strength(*_args):
            score, label, color = password_strength(pwd_entry.get())
            strength_value.configure(text=label, text_color=color)
            try:
                strength_bar.configure(progress_color=color)
            except Exception:
                pass
            self._animate_progress(strength_bar, score / 4)

        pwd_entry.bind("<KeyRelease>", update_strength)

        def generate_here():
            pwd_entry.configure(show="")
            eye.configure(text="🙈")
            pwd_entry.delete(0, "end")
            pwd_entry.insert(0, generate_password())
            update_strength()

        ctk.CTkButton(
            inner, text="✨  Сгенерировать пароль", height=36, corner_radius=11,
            font=(FONT, 11), fg_color="#152138", hover_color="#1d2d4e",
            border_width=1, border_color="#233455", text_color=TEXT,
            command=generate_here,
        ).pack(fill="x", pady=(12, 0))

        error_label = ctk.CTkLabel(inner, text="", font=(FONT, 11),
                                   text_color=DANGER, wraplength=400)
        error_label.pack(pady=(8, 0))

        buttons = ctk.CTkFrame(inner, fg_color="transparent")
        buttons.pack(fill="x", pady=(10, 0))

        def save_new(_event=None):
            srv = service_entry.get().strip()
            lgn = login_entry.get().strip()
            pwd = pwd_entry.get().strip()
            if not srv or not pwd:
                error_label.configure(
                    text="Заполните хотя бы название сервиса и пароль.")
                return
            self.entries.append(
                {"service": srv, "login": lgn, "password": pwd})
            try:
                save_vault(self.entries, self.master_password)
            except Exception:
                self.entries.pop()
                error_label.configure(text="Не удалось сохранить изменения.")
                return
            dialog.destroy()
            self.refresh_list(animate=True)
            self.show_toast("Запись добавлена в хранилище", icon="✓")

        ctk.CTkButton(
            buttons, text="Сохранить", width=170, height=42, corner_radius=12,
            font=(FONT, 13, "bold"), fg_color=ACCENT, hover_color=ACCENT_HOVER,
            text_color="#ffffff", command=save_new,
        ).pack(side="right")
        ctk.CTkButton(
            buttons, text="Отмена", width=110, height=42, corner_radius=12,
            font=(FONT, 12), fg_color="transparent", hover_color="#1a2842",
            text_color=MUTED, border_width=1, border_color="#233455",
            command=dialog.destroy,
        ).pack(side="right", padx=(0, 10))

        dialog.bind("<Return>", save_new)
        dialog.after(150, lambda: self._safe_focus(service_entry))

    # ---------- ОКНО ГЕНЕРАТОРА ПАРОЛЕЙ ----------
    def open_password_generator(self):
        dialog = self._make_dialog(480, 610, "Генератор паролей")
        inner = ctk.CTkFrame(dialog, fg_color="transparent")
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        head = ctk.CTkFrame(inner, fg_color="transparent")
        head.pack(fill="x")
        badge = ctk.CTkFrame(head, width=46, height=46, corner_radius=15,
                             fg_color="#172647", border_width=1,
                             border_color="#2b477f")
        badge.pack(side="left")
        badge.pack_propagate(False)
        ctk.CTkLabel(badge, text="✨", font=(EMOJI_FONT, 17)).place(
            relx=0.5, rely=0.5, anchor="center")

        titles = ctk.CTkFrame(head, fg_color="transparent")
        titles.pack(side="left", padx=(12, 0))
        ctk.CTkLabel(titles, text="Генератор паролей",
                     font=(FONT, 20, "bold"), text_color=TEXT,
                     anchor="w").pack(fill="x")
        ctk.CTkLabel(titles, text="Как в Bitwarden: длина и набор символов.",
                     font=(FONT, 11), text_color=MUTED, anchor="w").pack(
            fill="x")

        length_head = ctk.CTkFrame(inner, fg_color="transparent")
        length_head.pack(fill="x", pady=(18, 4))
        ctk.CTkLabel(length_head, text="Длина пароля", font=(FONT, 12),
                     text_color=TEXT, anchor="w").pack(side="left")
        length_value = ctk.CTkLabel(
            length_head, text="16", font=(FONT, 11, "bold"),
            text_color="#cfe0ff", fg_color="#16264a", corner_radius=8,
            width=44, height=26,
        )
        length_value.pack(side="right")

        length_slider = ctk.CTkSlider(
            inner, from_=4, to=64, number_of_steps=60, height=16,
            fg_color="#1a2742", progress_color=ACCENT,
            button_color="#dfe9ff", button_hover_color="#ffffff",
        )
        length_slider.pack(fill="x", pady=(4, 2))
        length_slider.set(16)

        options_label = ctk.CTkLabel(
            inner, text="НАБОР СИМВОЛОВ", font=(FONT, 9, "bold"),
            text_color="#65769a", anchor="w",
        )
        options_label.pack(fill="x", pady=(14, 4))

        options = ctk.CTkFrame(inner, fg_color="transparent")
        options.pack(fill="x")
        options.grid_columnconfigure(0, weight=1)
        options.grid_columnconfigure(1, weight=1)

        var_upper = tk.BooleanVar(value=True)
        var_lower = tk.BooleanVar(value=True)
        var_digits = tk.BooleanVar(value=True)
        var_symbols = tk.BooleanVar(value=True)

        def checkbox(text: str, variable, row: int, column: int):
            box = ctk.CTkCheckBox(
                options, text=text, variable=variable, font=(FONT, 12),
                text_color=TEXT, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                border_color="#3a5079", checkbox_width=20, checkbox_height=20,
                corner_radius=6,
            )
            box.grid(row=row, column=column, sticky="w", pady=4)
            return box

        check_upper = checkbox("A-Z", var_upper, 0, 0)
        check_lower = checkbox("a-z", var_lower, 0, 1)
        check_digits = checkbox("0-9", var_digits, 1, 0)
        check_symbols = checkbox("!@#$%", var_symbols, 1, 1)

        result_panel = ctk.CTkFrame(
            inner, fg_color=GLASS_DEEP, corner_radius=16, border_width=1,
            border_color="#22345a",
        )
        result_panel.pack(fill="x", pady=(16, 0))

        res_top = ctk.CTkFrame(result_panel, fg_color="transparent")
        res_top.pack(fill="x", padx=14, pady=(12, 0))
        ctk.CTkLabel(res_top, text="ПАРОЛЬ", font=(FONT, 9, "bold"),
                     text_color="#65769a", anchor="w").pack(side="left")
        strength_value = ctk.CTkLabel(res_top, text="—",
                                      font=(FONT, 9, "bold"),
                                      text_color=MUTED, anchor="e")
        strength_value.pack(side="right")

        result_entry = ctk.CTkEntry(
            result_panel, height=44, corner_radius=10, fg_color="#0c1729",
            border_width=0, font=(MONO, 15), justify="center",
            text_color="#dfe9ff",
        )
        result_entry.pack(fill="x", padx=12, pady=(8, 0))
        result_entry.configure(state="readonly")

        strength_bar = ctk.CTkProgressBar(
            result_panel, height=5, corner_radius=3, fg_color="#17233c",
            progress_color=DANGER,
        )
        strength_bar.pack(fill="x", padx=12, pady=(10, 12))
        strength_bar.set(0)

        def set_result(text: str):
            if not dialog.winfo_exists():
                return
            result_entry.configure(state="normal")
            result_entry.delete(0, "end")
            result_entry.insert(0, text)
            result_entry.configure(state="readonly")

        def update_strength(text: str):
            score, label, color = password_strength(text)
            strength_value.configure(text=label, text_color=color)
            try:
                strength_bar.configure(progress_color=color)
            except Exception:
                pass
            self._animate_progress(strength_bar, score / 4)

        def current_options():
            length = int(round(length_slider.get()))
            return dict(
                length=length,
                use_lower=var_lower.get(),
                use_upper=var_upper.get(),
                use_digits=var_digits.get(),
                use_symbols=var_symbols.get(),
            )

        def do_generate(shuffle: bool = True):
            opts = current_options()
            try:
                password = generate_password(**opts)
            except ValueError as exc:
                set_result("")
                strength_value.configure(text=str(exc), text_color=DANGER)
                return
            if not shuffle or not dialog.winfo_exists():
                set_result(password)
                update_strength(password)
                return

            # Небольшая анимация «перебора» перед финальным паролем
            def tick(frame: int = 0):
                if not dialog.winfo_exists():
                    return
                if frame < 7:
                    try:
                        fake = generate_password(**opts)
                    except ValueError:
                        fake = ""
                    set_result(fake)
                    dialog.after(42, lambda: tick(frame + 1))
                else:
                    set_result(password)
                    update_strength(password)

            tick()

        def on_length_change(_value):
            length_value.configure(text=str(int(round(length_slider.get()))))
            schedule_generate()

        def schedule_generate():
            job = getattr(dialog, "_gen_job", None)
            if job is not None:
                try:
                    dialog.after_cancel(job)
                except Exception:
                    pass
            dialog._gen_job = dialog.after(90, lambda: do_generate(False))

        length_slider.configure(command=on_length_change)
        for box in (check_upper, check_lower, check_digits, check_symbols):
            box.configure(command=schedule_generate)

        status = ctk.CTkLabel(inner, text="", font=(FONT, 10),
                              text_color=SUCCESS)
        status.pack(pady=(8, 0))

        def copy_generated():
            pwd = result_entry.get()
            if not pwd:
                status.configure(text="Сначала сгенерируйте пароль",
                                 text_color=DANGER)
                return
            if not self._copy_secret(pwd):
                status.configure(text="Не удалось скопировать — буфер занят",
                                 text_color=DANGER)
                return
            status.configure(
                text=f"Скопировано — буфер очистится через {CLIPBOARD_CLEAR_SECONDS} с",
                text_color=SUCCESS)

            def clear_status():
                try:
                    if dialog.winfo_exists():
                        status.configure(text="")
                except tk.TclError:
                    pass

            dialog.after(2200, clear_status)

        buttons = ctk.CTkFrame(inner, fg_color="transparent")
        buttons.pack(fill="x", pady=(10, 0))
        ctk.CTkButton(
            buttons, text="Сгенерировать", height=42, width=200,
            corner_radius=12, font=(FONT, 12, "bold"), fg_color=ACCENT,
            hover_color=ACCENT_HOVER, text_color="#ffffff",
            command=lambda: do_generate(True),
        ).pack(side="left")
        ctk.CTkButton(
            buttons, text="Копировать", height=42, width=150,
            corner_radius=12, font=(FONT, 12), fg_color="#152138",
            hover_color="#1d2d4e", border_width=1, border_color="#233455",
            text_color=TEXT, command=copy_generated,
        ).pack(side="left", padx=(10, 0))

        dialog.bind("<Return>", lambda _e: do_generate(True))
        do_generate(False)


if __name__ == "__main__":
    app = PasswordManagerApp()
    app.mainloop()




