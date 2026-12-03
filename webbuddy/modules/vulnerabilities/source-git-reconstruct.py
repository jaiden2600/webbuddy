# Loose objects are zlib "blob <size>\0<content>"; index v2/v3 only

import os
import re
import struct
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

MAX_FILES = 100


@Module(dependencies=["secrets-exposed"],
        description="Downloads and reconstructs tracked source files from an exposed .git directory")
def SourceGitReconstruct(target, context):
    Bases = context.Assets(kind="git_exposure", source=target)
    if not Bases:
        return []
    Base = Bases[0]

    Status, IndexData = http.GetBytes(Base + "/.git/index", timeout=15, rate=context.rate)
    if Status != 200 or not IndexData:
        return []

    Entries = ParseIndex(IndexData)
    if not Entries:
        return []
    Entries = Entries[:MAX_FILES]

    OutDirectory = os.path.join(context.bin, "git-recon", SafeName(target))
    Recovered = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 15)) as Pool:
        Futures = {Pool.submit(FetchBlob, Base, Sha, context.rate): Path for Path, Sha in Entries}
        for Future in as_completed(Futures):
            Path = Futures[Future]
            try:
                Content = Future.result()
            except Exception:
                continue
            if Content is None:
                continue
            WriteFile(OutDirectory, Path, Content)
            Recovered.append(Path)

    if not Recovered:
        return [Finding("Exposed .git index parsed but no blobs recovered", Base + "/.git/index",
                        severity="high", module="source-git-reconstruct",
                        evidence=f"{len(Entries)} tracked file(s) enumerated, all object fetches failed")]
    return [Finding("Source code reconstructed from exposed .git repository", Base + "/.git/",
                    severity="critical", module="source-git-reconstruct",
                    evidence=f"{len(Recovered)} of {len(Entries)} tracked file(s) recovered to "
                             f"{OutDirectory}, e.g. {', '.join(Recovered[:5])}")]


def FetchBlob(base, sha, rate):
    Url = f"{base}/.git/objects/{sha[:2]}/{sha[2:]}"
    Status, Data = http.GetBytes(Url, timeout=10, rate=rate)
    if Status != 200 or not Data:
        return None
    try:
        Raw = zlib.decompress(Data)
    except Exception:
        return None
    NullPosition = Raw.find(b"\x00")
    if NullPosition == -1 or not Raw[:NullPosition].startswith(b"blob "):
        return None
    return Raw[NullPosition + 1:]


def WriteFile(output, path, content):
    SafePath = re.sub(r"\.\.+", ".", path).lstrip("/")
    FullPath = os.path.join(output, *SafePath.split("/"))
    os.makedirs(os.path.dirname(FullPath), exist_ok=True)
    with open(FullPath, "wb") as File:
        File.write(content[:5_000_000])


def SafeName(target):
    return re.sub(r"[^\w.-]", "_", target)[:80]


def ParseIndex(data):
    if len(data) < 12 or data[:4] != b"DIRC":
        return []
    Version, Count = struct.unpack(">II", data[4:12])
    if Version not in (2, 3):
        return []

    Entries = []
    Offset = 12
    for EntryIndex in range(Count):
        Start = Offset
        if Offset + 62 > len(data):
            break
        Sha1 = data[Offset + 40:Offset + 60].hex()
        Flags = struct.unpack(">H", data[Offset + 60:Offset + 62])[0]
        Offset += 62
        if Flags & 0x4000:  # extended flag bit -> two more flag bytes present
            Offset += 2
        NullPosition = data.find(b"\x00", Offset)
        if NullPosition == -1:
            break
        Path = data[Offset:NullPosition].decode("utf-8", errors="replace")
        Offset = NullPosition + 1
        Consumed = Offset - Start
        Offset += (8 - (Consumed % 8)) % 8
        Entries.append((Path, Sha1))
    return Entries
