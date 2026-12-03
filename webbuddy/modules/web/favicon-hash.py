import base64
import hashlib
import re
import urllib.parse

from webbuddy.sdk import Context, Finding, Module, http

ICON_REGEX = re.compile(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*>', re.I)
HREF_REGEX = re.compile(r'href=["\']([^"\']+)["\']', re.I)
# ICO, CUR, PNG, GIF, JPEG, BMP
IMAGE_SIGNATURES = (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00", b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"BM")

# MurmurHash3 x86_32 mixing constants
MURMUR_FIRST = 0xCC9E2D51
MURMUR_SECOND = 0x1B873593
MASK = 0xFFFFFFFF


@Module(dependencies=["http-probe"], description="Computes MD5 and Shodan-comparable mmh3 hashes of a host's favicon")
def FaviconHash(target: str, context: Context) -> list:
    Url = target if target.startswith("http") else f"https://{target}"
    FaviconUrl = FaviconLocation(Url, context)
    # Bytes, not text: decoding would corrupt the hash
    Status, Content = http.GetBytes(FaviconUrl, timeout=10, rate=context.rate)
    if Status != 200 or not Content or not IsImage(Content):
        return []

    Md5 = hashlib.md5(Content).hexdigest()
    Mmh3 = ShodanFaviconHash(Content)

    return [Finding("Favicon hash computed", FaviconUrl, severity="info",
                    module="favicon-hash",
                    evidence=f"md5={Md5}, mmh3={Mmh3} (search Shodan/Censys: http.favicon.hash:{Mmh3})")]


# Catch-all servers answer /favicon.ico with HTML
def IsImage(content: bytes) -> bool:
    if content.startswith(IMAGE_SIGNATURES) or content[8:12] == b"WEBP":
        return True
    Head = content[:512].lstrip().lower()
    return Head.startswith((b"<svg", b"<?xml")) and b"<svg" in content[:4096].lower()


def FaviconLocation(url: str, context: Context) -> str:
    # Declared <link rel="icon"> first, else /favicon.ico
    Response = context.CachedGet(url, timeout=10, rate=context.rate)
    if Response.status and Response.text:
        LinkTag = ICON_REGEX.search(Response.text)
        if LinkTag:
            Href = HREF_REGEX.search(LinkTag.group(0))
            if Href and not Href.group(1).startswith("data:"):
                return urllib.parse.urljoin(Response.url or url, Href.group(1))
    return url.rstrip("/") + "/favicon.ico"


def ShodanFaviconHash(content: bytes) -> int:
    # encodebytes wraps at 76 chars, like Shodan
    return Murmur3Hash(base64.encodebytes(content))


def Rotate(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & MASK


def Murmur3Hash(data: bytes) -> int:
    Length = len(data)
    BlockCount = Length // 4
    Hash = 0

    for Index in range(BlockCount):
        Block = int.from_bytes(data[Index * 4:Index * 4 + 4], "little")
        Block = (Block * MURMUR_FIRST) & MASK
        Block = Rotate(Block, 15)
        Block = (Block * MURMUR_SECOND) & MASK
        Hash ^= Block
        Hash = Rotate(Hash, 13)
        Hash = (Hash * 5 + 0xE6546B64) & MASK

    Tail = data[BlockCount * 4:]
    if Tail:
        Block = int.from_bytes(Tail, "little")
        Block = (Block * MURMUR_FIRST) & MASK
        Block = Rotate(Block, 15)
        Block = (Block * MURMUR_SECOND) & MASK
        Hash ^= Block

    Hash ^= Length
    Hash ^= Hash >> 16
    Hash = (Hash * 0x85EBCA6B) & MASK
    Hash ^= Hash >> 13
    Hash = (Hash * 0xC2B2AE35) & MASK
    Hash ^= Hash >> 16

    # Shodan reports a signed 32-bit int
    return Hash - 0x100000000 if Hash >= 0x80000000 else Hash
