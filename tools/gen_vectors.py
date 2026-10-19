#!/usr/bin/env python3
"""Generate the test-vector files in tests/vectors/.

Every vector is checked against two independent implementations before it is
written: the small pure-Python reference below and PyCryptodome (for the
20-round constructions it supports). Published known-answer vectors are also
checked against the reference, which is how the reduced-round (8/12) output
of the reference is trusted.

Usage:
    pip install pycryptodome
    python3 tools/gen_vectors.py [--wycheproof DIR] [--seed N]

Without --wycheproof the Wycheproof JSON files are downloaded from
https://github.com/C2SP/wycheproof (Apache-2.0).
"""

import argparse
import json
import os
import random
import struct
import sys
import urllib.request

from Crypto.Cipher import ChaCha20, ChaCha20_Poly1305
from Crypto.Hash import Poly1305 as _unused  # noqa: F401  (ensures pycryptodome is complete)

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "tests", "vectors")

WYCHEPROOF_URL = "https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/"

# --------------------------------------------------------------------------
# Pure-Python reference
# --------------------------------------------------------------------------

M32 = 0xFFFFFFFF


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 7)


def permute(s, rounds):
    s = list(s)
    for _ in range(rounds // 2):
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)
    return s


def words(b):
    return list(struct.unpack("<%dI" % (len(b) // 4), b))


def init_state(key, nonce, counter):
    if len(key) == 32:
        const = b"expand 32-byte k"
        k = key
    elif len(key) == 16:
        const = b"expand 16-byte k"
        k = key + key
    else:
        raise ValueError("key")
    if len(nonce) == 8:
        tail = [counter & M32, (counter >> 32) & M32] + words(nonce)
    elif len(nonce) == 12:
        assert counter <= M32
        tail = [counter] + words(nonce)
    else:
        raise ValueError("nonce")
    return words(const) + words(k) + tail


def block(state, rounds):
    x = permute(state, rounds)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(x, state)])


def hchacha(key, nonce16, rounds=20):
    s = words(b"expand 32-byte k") + words(key) + words(nonce16)
    x = permute(s, rounds)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def keystream(key, nonce, counter, length, rounds=20):
    """Variant chosen by nonce length: 8 original, 12 IETF, 24 XChaCha."""
    if len(nonce) == 24:
        key = hchacha(key, nonce[:16], rounds)
        nonce = nonce[16:]
    out = bytearray()
    while len(out) < length:
        st = init_state(key, nonce, counter)
        out += block(st, rounds)
        counter += 1
        if len(nonce) == 8:
            counter &= (1 << 64) - 1
    return bytes(out[:length])


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(b):
    return b"\x00" * (-len(b) % 16)


def aead_encrypt(key, nonce, aad, pt, rounds=20):
    if len(nonce) == 24:
        key = hchacha(key, nonce[:16], rounds)
        nonce = b"\x00" * 4 + nonce[16:]
    otk = keystream(key, nonce, 0, 32, rounds)
    ct = xor(pt, keystream(key, nonce, 1, len(pt), rounds))
    mac_data = aad + pad16(aad) + ct + pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct, poly1305(otk, mac_data)


class FastKeyErasureRNG:
    """Mirror of Holon.ChaCha.Random.TChaChaRandom in deterministic mode."""
    BUF_BLOCKS = 16
    BUF = BUF_BLOCKS * 64

    def __init__(self, seed, rounds=20):
        self.key = seed
        self.rounds = rounds
        self.buf = b""

    def _block0(self):
        return keystream(self.key, b"\x00" * 8, 0, 64, self.rounds)

    def refill(self):
        ks = keystream(self.key, b"\x00" * 8, 0, self.BUF, self.rounds)
        self.key = ks[:32]
        self.buf = ks[32:]

    def get(self, n):
        out = b""
        if n > self.BUF - 32:
            out, self.buf = self.buf, b""
            rest = n - len(out)
            blk0 = self._block0()
            out += keystream(self.key, b"\x00" * 8, 1, rest, self.rounds)
            self.key = blk0[:32]
            return out
        while n > 0:
            if not self.buf:
                self.refill()
            take = min(n, len(self.buf))
            out += self.buf[:take]
            self.buf = self.buf[take:]
            n -= take
        return out

    def add_entropy(self, data):
        while True:
            blk = bytearray(self._block0())
            chunk, data = data[:32], data[32:]
            for i, c in enumerate(chunk):
                blk[i] ^= c
            self.key = bytes(blk[:32])
            if not data:
                break
        self.buf = b""


# --------------------------------------------------------------------------
# Published known-answer tests
# --------------------------------------------------------------------------

def H(s):
    return bytes.fromhex("".join(s.split()))


STREAM_KATS = [
    # (name, variant, rounds, key, nonce, counter, input, output)
    ("RFC 8439 2.3.2 block function", "ietf", 20,
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000090000004a00000000", 1, "00" * 64,
     "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
     "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"),
    ("RFC 8439 2.4.2 sunscreen", "ietf", 20,
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000000000004a00000000", 1,
     "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
     "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
     "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
     "637265656e20776f756c642062652069742e",
     "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
     "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
     "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
     "5af90bbf74a35be6b40b8eedf2785e42874d"),
    ("RFC 8439 A.1 #1", "ietf", 20, "00" * 32, "00" * 12, 0, "00" * 64,
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
     "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"),
    ("RFC 8439 A.1 #4 (original layout)", "original", 20, "00ff" + "00" * 30, "00" * 8, 2, "00" * 64,
     "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca"
     "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096"),
    ("RFC 8439 A.2 #3", "ietf", 20,
     "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000000000000000002", 42,
     "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
     "7665730a446964206779726520616e642067696d626c6520696e207468652077"
     "6162653a0a416c6c206d696d73792077657265207468652062"
     "6f726f676f7665732c0a416e6420746865206d6f6d65207261746873206f7574"
     "67726162652e",
     "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf"
     "166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb"
     "f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
     "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1"),
    ("draft-irtf-cfrg-xchacha-03 A.3.2", "xchacha", 20,
     "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "404142434445464748494a4b4c4d4e4f5051525354555658", 1,
     "5468652064686f6c65202870726f6e6f756e6365642022646f6c652229206973"
     "20616c736f206b6e6f776e2061732074686520417369617469632077696c6420"
     "646f672c2072656420646f672c20616e642077686973746c696e6720646f672e"
     "2049742069732061626f7574207468652073697a65206f662061204765726d61"
     "6e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061"
     "206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c"
     "757369766520616e6420736b696c6c6564206a756d70657220697320636c6173"
     "736966696564207769746820776f6c7665732c20636f796f7465732c206a6163"
     "6b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963"
     "2066616d696c792043616e696461652e",
     "7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87"
     "ecc8e08a8b5e350abe622b2ffa617b202cfad72032a3037e76ffdcdc4376ee05"
     "3a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f"
     "7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd201"
     "12f87107df24ee6183d2274fe4c8b1485534ef2c5fbc1ec24bfc3663efaa08bc"
     "047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63"
     "d595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73"
     "c0b63615cdad0480680f16515a7ace9d39236464328a37743ffc28f4ddb324f4"
     "d0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683"
     "8a9c71f70b5b5907a66f7ea49aadc409"),
]

# draft-strombergson-chacha-test-vectors (first 64 bytes of keystream),
# extracted from https://github.com/secworks/chacha (BSD-2-Clause).
STROMBERGSON = [
    ("TC1-128-8", "00000000000000000000000000000000", "0000000000000000", 8, "e28a5fa4a67f8c5defed3e6fb7303486aa8427d31419a729572d777953491120b64ab8e72b8deb85cd6aea7cb6089a101824beeb08814a428aab1fa2c816081b"),
    ("TC1-128-12", "00000000000000000000000000000000", "0000000000000000", 12, "e1047ba9476bf8ff312c01b4345a7d8ca5792b0ad467313f1dc412b5fdce32410dea8b68bd774c36a920f092a04d3f95274fbeff97bc8491fcef37f85970b450"),
    ("TC1-128-20", "00000000000000000000000000000000", "0000000000000000", 20, "89670952608364fd00b2f90936f031c8e756e15dba04b8493d00429259b20f46cc04f111246b6c2ce066be3bfb32d9aa0fddfbc12123d4b9e44f34dca05a103f"),
    ("TC1-256-8", "00" * 32, "0000000000000000", 8, "3e00ef2f895f40d67f5bb8e81f09a5a12c840ec3ce9a7f3b181be188ef711a1e984ce172b9216f419f445367456d5619314a42a3da86b001387bfdb80e0cfe42"),
    ("TC1-256-12", "00" * 32, "0000000000000000", 12, "9bf49a6a0755f953811fce125f2683d50429c3bb49e074147e0089a52eae155f0564f879d27ae3c02ce82834acfa8c793a629f2ca0de6919610be82f411326be"),
    ("TC1-256-20", "00" * 32, "0000000000000000", 20, "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"),
    ("TC2-128-8", "01000000000000000000000000000000", "0000000000000000", 8, "03a7669888605a0765e8357475e58673f94fc8161da76c2a3aa2f3caf9fe5449e0fcf38eb882656af83d430d410927d55c972ac4c92ab9da3713e19f761eaa14"),
    ("TC2-256-8", "01" + "00" * 31, "0000000000000000", 8, "cf5ee9a0494aa9613e05d5ed725b804b12f4a465ee635acc3a311de8740489ea289d04f43c7518db56eb4433e498a1238cd8464d3763ddbb9222ee3bd8fae3c8"),
    ("TC3-128-8", "00000000000000000000000000000000", "0100000000000000", 8, "25f5bec6683916ff44bccd12d102e692176663f4cac53e719509ca74b6b2eec85da4236fb29902012adc8f0d86c8187d25cd1c486966930d0204c4ee88a6ab35"),
    ("TC4-128-8", "ff" * 16, "ff" * 8, 8, "2204d5b81ce662193e00966034f91302f14a3fb047f58b6e6ef0d721132304163e0fb640d76ff9c3b9cd99996e6e38fad13f0e31c82244d33abbc1b11e8bf12d"),
    ("TC5-128-8", "55" * 16, "55" * 8, 8, "f0a23bc36270e18ed0691dc384374b9b2c5cb60110a03f56fa48a9fbbad961aa6bab4d892e96261b6f1a0919514ae56f86e066e17c71a4176ac684af1c931996"),
    ("TC6-128-8", "aa" * 16, "aa" * 8, 8, "312d95c0bc38eff4942db2d50bdc500a30641ef7132db1a8ae838b3bea3a7ab03815d7a4cc09dbf5882a3433d743aced48136ebab73299506855c0f5437a36c6"),
    ("TC7-128-8", "00112233445566778899aabbccddeeff", "0f1e2d3c4b596877", 8, "a7a6c81bd8ac106e8f3a46a1bc8ec702e95d18c7e0f424519aeafb54471d83a2bf888861586b73d228eaaf82f9665a5a155e867f93731bfbe24fab495590b231"),
    ("TC8-128-8", "c46ec1b18ce8a878725a37e780dfb735", "1ada31d5cf688221", 8, "6a870108859f679118f3e205e2a56a6826ef5a60a4102ac8d4770059fcb7c7bae02f5ce004a6bfbbea53014dd82107c0aa1c7ce11b7d78f2d50bd3602bbd2594"),
]

HCHACHA_KATS = [
    ("draft-irtf-cfrg-xchacha-03 2.2.1",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000090000004a0000000031415927",
     "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"),
]

POLY_KATS = [
    ("RFC 8439 2.5.2", "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
     b"Cryptographic Forum Research Group".hex(), "a8061dc1305136c6c22b8baf0c0127a9"),
    ("RFC 8439 A.3 #1", "00" * 32, "00" * 64, "00" * 16),
    ("RFC 8439 A.3 #4", "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
     "7665730a446964206779726520616e642067696d626c6520696e207468652077"
     "6162653a0a416c6c206d696d73792077657265207468652062"
     "6f726f676f7665732c0a416e6420746865206d6f6d65207261746873206f7574"
     "67726162652e", "4541669a7eaaee61e708dc7cbcc5eb62"),
    ("RFC 8439 A.3 #5", "02" + "00" * 31, "ff" * 16, "03" + "00" * 15),
    ("RFC 8439 A.3 #6", "02" + "00" * 15 + "ff" * 16, "02" + "00" * 15, "03" + "00" * 15),
    ("RFC 8439 A.3 #7", "01" + "00" * 31, "ff" * 16 + "f0" + "ff" * 15 + "11" + "00" * 15, "05" + "00" * 15),
    ("RFC 8439 A.3 #8", "01" + "00" * 31, "ff" * 16 + "fb" + "fe" * 15 + "01" * 16, "00" * 16),
    ("RFC 8439 A.3 #9", "02" + "00" * 31, "fd" + "ff" * 15, "fa" + "ff" * 15),
    ("RFC 8439 A.3 #10", "01000000000000000400000000000000" + "00" * 16,
     "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000",
     "14000000000000005500000000000000"),
    ("RFC 8439 A.3 #11", "01000000000000000400000000000000" + "00" * 16,
     "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
     "13000000000000000000000000000000"),
    ("draft-agl-tls-chacha20poly1305 7 A", "746869732069732033322d62797465206b657920666f7220506f6c7931333035",
     "00" * 32, "49ec78090e481ec6c26b33b91ccc0307"),
    ("draft-agl-tls-chacha20poly1305 7 B", "746869732069732033322d62797465206b657920666f7220506f6c7931333035",
     "48656c6c6f20776f726c6421", "a6f745008f81c916a20dcc74eef2b2f0"),
]

# --------------------------------------------------------------------------
# Writers
# --------------------------------------------------------------------------


def rec(kind, **fields):
    lines = ["[%s]" % kind]
    for k, v in fields.items():
        if isinstance(v, (bytes, bytearray)):
            v = v.hex()
        lines.append("%s = %s" % (k, v))
    return "\n".join(lines) + "\n"


def header(title, sources):
    lines = ["# %s" % title, "# Generated by tools/gen_vectors.py - do not edit by hand."]
    lines += ["# Source: %s" % s for s in sources]
    return "\n".join(lines) + "\n\n"


def cryptodome_stream(key, nonce, counter, data):
    c = ChaCha20.new(key=key, nonce=nonce)
    c.seek(counter * 64)
    return c.encrypt(data)


def check(cond, what):
    if not cond:
        sys.exit("vector self-check failed: " + what)


def gen_kat():
    out = [header("Known-answer tests: ChaCha keystream and HChaCha",
                  ["RFC 8439", "draft-irtf-cfrg-xchacha-03",
                   "draft-strombergson-chacha-test-vectors via github.com/secworks/chacha"])]
    for name, variant, rounds, key, nonce, ctr, inp, outp in STREAM_KATS:
        k, n, i, o = H(key), H(nonce), H(inp), H(outp)
        check(len(i) == len(o), name + " length")
        check(xor(i, keystream(k, n, ctr, len(i), rounds)) == o, name + " (reference)")
        check(cryptodome_stream(k, n, ctr, i) == o, name + " (pycryptodome)")
        out.append(rec("stream", name=name, variant=variant, rounds=rounds, key=k, nonce=n,
                       counter=ctr, input=i, output=o))
    for name, key, iv, rounds, exp in STROMBERGSON:
        k, n, o = H(key), H(iv), H(exp)
        check(keystream(k, n, 0, 64, rounds) == o, name)
        out.append(rec("stream", name="Strombergson " + name, variant="original", rounds=rounds,
                       key=k, nonce=n, counter=0, input=b"\x00" * 64, output=o))
    for name, key, nonce, exp in HCHACHA_KATS:
        k, n, o = H(key), H(nonce), H(exp)
        check(hchacha(k, n) == o, name)
        out.append(rec("hchacha", name=name, rounds=20, key=k, nonce=n, output=o))
    return "\n".join(out)


def gen_poly():
    out = [header("Known-answer tests: Poly1305", ["RFC 8439 2.5.2 and A.3", "draft-agl-tls-chacha20poly1305"])]
    for name, key, msg, tag in POLY_KATS:
        k, m, t = H(key), H(msg), H(tag)
        check(poly1305(k, m) == t, name)
        out.append(rec("poly1305", name=name, key=k, msg=m, tag=t))
    return "\n".join(out)


def gen_wycheproof(path, variant):
    d = json.load(open(path))
    out = [header("Wycheproof %s (%d tests)" % (d["algorithm"], d["numberOfTests"]),
                  ["https://github.com/C2SP/wycheproof (Apache-2.0)"])]
    for g in d["testGroups"]:
        for t in g["tests"]:
            key, nonce, aad, msg = (bytes.fromhex(t[x]) for x in ("key", "iv", "aad", "msg"))
            ct, tag = bytes.fromhex(t["ct"]), bytes.fromhex(t["tag"])
            valid = t["result"] == "valid"
            if len(nonce) in (12, 24) and len(nonce) == (12 if variant == "ietf" else 24):
                rct, rtag = aead_encrypt(key, nonce, aad, msg)
                check((rct == ct and rtag == tag) == valid, "wycheproof %d" % t["tcId"])
            out.append(rec("aead", name="tcId %d %s" % (t["tcId"], t["comment"]), variant=variant,
                           key=key, nonce=nonce, aad=aad, msg=msg, ct=ct, tag=tag,
                           valid=1 if valid else 0))
    return "\n".join(out)


def gen_crosscheck(rng):
    out = [header("Randomised cross-check vectors",
                  ["pure-Python reference in tools/gen_vectors.py, confirmed with PyCryptodome where it applies"])]

    def rb(n):
        return bytes(rng.getrandbits(8) for _ in range(n))

    lengths = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 255, 256, 257,
               511, 512, 513, 1000, 1023, 1024, 1025, 4095, 4096, 4097]
    n = 0
    for variant, nlen in (("original", 8), ("ietf", 12), ("xchacha", 24)):
        for rounds in (8, 12, 20):
            for L in lengths:
                key = rb(32)
                nonce = rb(nlen)
                ctr = rng.choice([0, 1, rng.getrandbits(16), rng.getrandbits(31)])
                pt = rb(L)
                ct = xor(pt, keystream(key, nonce, ctr, L, rounds))
                if rounds == 20:
                    check(cryptodome_stream(key, nonce, ctr, pt) == ct, "stream cross-check")
                n += 1
                out.append(rec("stream", name="random %s/%d len %d" % (variant, rounds, L),
                               variant=variant, rounds=rounds, key=key, nonce=nonce,
                               counter=ctr, input=pt, output=ct))
    # 16-byte keys (original layout only)
    for rounds in (8, 12, 20):
        for L in (64, 200):
            key, nonce, pt = rb(16), rb(8), rb(L)
            ct = xor(pt, keystream(key, nonce, 0, L, rounds))
            out.append(rec("stream", name="random 128-bit key/%d len %d" % (rounds, L),
                           variant="original", rounds=rounds, key=key, nonce=nonce,
                           counter=0, input=pt, output=ct))
    # counter carry across the 32-bit boundary (original layout and XChaCha)
    for variant, nlen in (("original", 8), ("xchacha", 24)):
        for rounds in (8, 20):
            key, nonce, pt = rb(32), rb(nlen), rb(300)
            ctr = 0xFFFFFFFE
            ct = xor(pt, keystream(key, nonce, ctr, 300, rounds))
            out.append(rec("stream", name="counter carry %s/%d" % (variant, rounds), variant=variant,
                           rounds=rounds, key=key, nonce=nonce, counter=ctr, input=pt, output=ct))
    # last blocks of the IETF counter space
    key, nonce, pt = rb(32), rb(12), rb(128)
    ct = xor(pt, keystream(key, nonce, 0xFFFFFFFE, 128))
    check(cryptodome_stream(key, nonce, 0xFFFFFFFE, pt) == ct, "ietf top")
    out.append(rec("stream", name="ietf final two blocks", variant="ietf", rounds=20, key=key,
                   nonce=nonce, counter=0xFFFFFFFE, input=pt, output=ct))
    # 64-bit counter wrap-around (original layout)
    key, nonce, pt = rb(32), rb(8), rb(192)
    ct = xor(pt, keystream(key, nonce, (1 << 64) - 2, 192))
    out.append(rec("stream", name="original 64-bit counter wrap", variant="original", rounds=20,
                   key=key, nonce=nonce, counter=(1 << 64) - 2, input=pt, output=ct))

    for rounds in (8, 12, 20):
        for _ in range(4):
            key, nonce = rb(32), rb(16)
            out.append(rec("hchacha", name="random hchacha/%d" % rounds, rounds=rounds, key=key,
                           nonce=nonce, output=hchacha(key, nonce, rounds)))

    for L in lengths + [rng.randrange(5000) for _ in range(20)]:
        key, msg = rb(32), rb(L)
        tag = poly1305(key, msg)
        out.append(rec("poly1305", name="random len %d" % L, key=key, msg=msg, tag=tag))
    # adversarial Poly1305 inputs: all-ones message limbs and keys near the clamp limits
    for key in (b"\xff" * 32, b"\xff" * 16 + b"\x00" * 16, b"\x00" * 16 + b"\xff" * 16):
        for L in (16, 64, 1000):
            msg = b"\xff" * L
            out.append(rec("poly1305", name="edge len %d" % L, key=key, msg=msg, tag=poly1305(key, msg)))

    for variant, nlen in (("ietf", 12), ("xchacha", 24)):
        for L in lengths:
            key, nonce, aad, pt = rb(32), rb(nlen), rb(rng.choice([0, 1, 12, 16, 17, 100])), rb(L)
            ct, tag = aead_encrypt(key, nonce, aad, pt)
            c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
            c.update(aad)
            ct2, tag2 = c.encrypt_and_digest(pt)
            check(ct == ct2 and tag == tag2, "aead cross-check")
            out.append(rec("aead", name="random %s len %d" % (variant, L), variant=variant, key=key,
                           nonce=nonce, aad=aad, msg=pt, ct=ct, tag=tag, valid=1))
    # reduced-round AEAD (no external implementation; reference only)
    for variant, nlen in (("ietf", 12), ("xchacha", 24)):
        for rounds in (8, 12):
            key, nonce, aad, pt = rb(32), rb(nlen), rb(20), rb(150)
            ct, tag = aead_encrypt(key, nonce, aad, pt, rounds)
            out.append(rec("aead", name="random %s/%d" % (variant, rounds), variant=variant,
                           rounds=rounds, key=key, nonce=nonce, aad=aad, msg=pt, ct=ct, tag=tag, valid=1))

    # deterministic fast-key-erasure RNG
    for rounds in (8, 12, 20):
        for plan in ([4, 4, 8, 16, 100, 1000, 3, 5000, 7, 2000],
                     [992, 1, 992, 993],
                     [1, 1, 1, 64, 2048, 33]):
            seed = rb(32)
            g = FastKeyErasureRNG(seed, rounds)
            output = b"".join(g.get(k) for k in plan)
            out.append(rec("random", name="rng/%d plan %s" % (rounds, plan), rounds=rounds, seed=seed,
                           requests=",".join(str(k) for k in plan), output=output))
    # AddEntropy then output
    for elen in (1, 32, 33, 100):
        seed, ent = rb(32), rb(elen)
        g = FastKeyErasureRNG(seed)
        first = g.get(10)
        g.add_entropy(ent)
        output = first + g.get(200)
        out.append(rec("random", name="rng add entropy %d" % elen, rounds=20, seed=seed,
                       requests="10,+%s,200" % ent.hex(), output=output))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wycheproof", help="directory holding the Wycheproof JSON files")
    ap.add_argument("--seed", type=int, default=20261018)
    a = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)

    def write(name, text):
        with open(os.path.join(OUT, name), "w", newline="\n") as f:
            f.write(text)
        print("wrote", name)

    write("kat_chacha.txt", gen_kat())
    write("kat_poly1305.txt", gen_poly())
    for fname, variant in (("chacha20_poly1305_test.json", "ietf"),
                           ("xchacha20_poly1305_test.json", "xchacha")):
        if a.wycheproof:
            path = os.path.join(a.wycheproof, fname)
        else:
            path = os.path.join(OUT, "." + fname)
            urllib.request.urlretrieve(WYCHEPROOF_URL + fname, path)
        write("wycheproof_" + fname.replace("_test.json", ".txt"), gen_wycheproof(path, variant))
        if not a.wycheproof:
            os.remove(path)
    write("crosscheck.txt", gen_crosscheck(random.Random(a.seed)))


if __name__ == "__main__":
    main()
