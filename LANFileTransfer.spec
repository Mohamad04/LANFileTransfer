# Windows x64 onedir sender. The wire protocol uses Python's ssl module.
from pathlib import PurePosixPath

a = Analysis(["app.py"], excludes=["PySide6.QtNetwork"])
def needed(entry):
    path = PurePosixPath(entry[0].replace("\\", "/").lower())
    return (path.name not in {"qt6network.dll", "qtuiotouchplugin.dll"}
            and not {"tls", "networkinformation"}.intersection(path.parts))

a.binaries = [entry for entry in a.binaries if needed(entry)]
a.datas = [entry for entry in a.datas if needed(entry)]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="LANFileTransfer",
          console=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="LANFileTransfer", upx=False)
