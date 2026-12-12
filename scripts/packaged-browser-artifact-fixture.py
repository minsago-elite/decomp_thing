"""Write a deterministic stored ZIP, in bounded chunks, before the packaged server starts."""
import sys
from zipfile import ZipFile, ZipInfo

with ZipFile(sys.argv[1], "x") as archive:
    with archive.open(ZipInfo("synthetic-source.txt"), "w") as entry:
        line = b"/* synthetic source archive fixture */\n"
        chunk = (line * (65536 // len(line) + 1))[:65536]
        for index in range(2048):
            entry.write(index.to_bytes(4, "little") + chunk[4:])
