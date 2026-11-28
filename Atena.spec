# Receita de distribuição; construir e testar no sistema de destino.
from pathlib import Path
import reportlab
root = Path(SPECPATH)
a = Analysis([str(root / 'main.py')], pathex=[str(root)],
             binaries=[], datas=[(str(root/'styles.qss'), '.'),
                                  (str(root/'assets'), 'assets'),
                                  (str(Path(reportlab.__file__).parent/'fonts'), 'reportlab/fonts')],
             hiddenimports=['app', 'scanner_network', 'nvd_client', 'scanner_local'],
             hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=[],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='Atena',
          debug=False, bootloader_ignore_signals=False, strip=False,
          upx=False, console=False)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='Atena')
