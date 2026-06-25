# -*- coding: utf-8 -*-
__author__ = "qyh"
__date__ = "2018/10/16 9:22"

import binascii
import struct
import base64
import json
import os
import re
import glob
import argparse
from Crypto.Cipher import AES

ALLOWED_FORMATS = frozenset(['mp3', 'flac', 'm4a', 'aac', 'wav', 'ogg', 'wma', 'ape'])


def dump(file_path):
    # 十六进制转字符串
    core_key = binascii.a2b_hex("687A4852416D736F356B496E62617857")
    meta_key = binascii.a2b_hex("2331346C6A6B5F215C5D2630553C2728")
    def unpad(s):
        return s[0 : -(s[-1] if type(s[-1]) is int else ord(s[-1]))]
    with open(file_path, "rb") as f:
        header = f.read(8)
        # 字符串转十六进制
        assert binascii.b2a_hex(header) == b"4354454e4644414d"
        f.seek(2, 1)
        key_length = f.read(4)
        key_length = struct.unpack("<I", bytes(key_length))[0]
        key_data = f.read(key_length)
        key_data_array = bytearray(key_data)
        for i in range(0, len(key_data_array)):
            key_data_array[i] ^= 0x64
        key_data = bytes(key_data_array)
        cryptor = AES.new(core_key, AES.MODE_ECB)
        key_data = unpad(cryptor.decrypt(key_data))[17:]
        key_length = len(key_data)
        key_data = bytearray(key_data)
        key_box = bytearray(range(256))
        c = 0
        last_byte = 0
        key_offset = 0
        for i in range(256):
            swap = key_box[i]
            c = (swap + last_byte + key_data[key_offset]) & 0xFF
            key_offset += 1
            if key_offset >= key_length:
                key_offset = 0
            key_box[i] = key_box[c]
            key_box[c] = swap
            last_byte = c
        meta_length = f.read(4)
        meta_length = struct.unpack("<I", bytes(meta_length))[0]
        meta_data = f.read(meta_length)
        meta_data_array = bytearray(meta_data)
        for i in range(0, len(meta_data_array)):
            meta_data_array[i] ^= 0x63
        meta_data = bytes(meta_data_array)
        meta_data = base64.b64decode(meta_data[22:])
        cryptor = AES.new(meta_key, AES.MODE_ECB)
        meta_data = unpad(cryptor.decrypt(meta_data)).decode("utf-8")[6:]
        meta_data = json.loads(meta_data)
        crc32 = f.read(4)
        crc32 = struct.unpack("<I", bytes(crc32))[0]
        f.seek(5, 1)
        image_size = f.read(4)
        image_size = struct.unpack("<I", bytes(image_size))[0]
        f.read(image_size)
        raw_format = str(meta_data.get("format", "mp3")).lower()
        raw_format = re.sub(r'[^a-z0-9]', '', raw_format)
        fmt = raw_format if raw_format in ALLOWED_FORMATS else "mp3"
        file_name = os.path.basename(file_path).rsplit(".ncm", 1)[0] + "." + fmt
        out_path = os.path.join(os.path.dirname(file_path), file_name)
        with open(out_path, "wb") as m:
            while True:
                chunk = bytearray(f.read(0x8000))
                chunk_length = len(chunk)
                if not chunk:
                    break
                for i in range(1, chunk_length + 1):
                    j = i & 0xFF
                    chunk[i - 1] ^= key_box[
                        (key_box[j] + key_box[(key_box[j] + j) & 0xFF]) & 0xFF
                    ]
                m.write(chunk)
    return file_name


if __name__ == "__main__":
    args = argparse.ArgumentParser()

    args.add_argument("filepath", type=str, help="ncm file path")

    args = args.parse_args()

    files = glob.glob(args.filepath)

    for file in files:
        dump(file)
