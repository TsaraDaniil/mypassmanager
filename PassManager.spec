# -*- mode: python ; coding: utf-8 -*-
import os

project_dir = SPECPATH
assets_dir = os.path.join(project_dir, 'assets')

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[
        (os.path.join(assets_dir, 'app.ico'), 'assets'),
        (os.path.join(assets_dir, 'app_icon_32.png'), 'assets'),
        (os.path.join(assets_dir, 'app_icon_64.png'), 'assets'),
        (os.path.join(assets_dir, 'app_icon_256.png'), 'assets'),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PIL'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='PassManager',
    icon=os.path.join(assets_dir, 'app.ico'),
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
