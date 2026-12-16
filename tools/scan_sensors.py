#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_sensors.py — 扫 sensors HAL 里的字符串线索（YAS537 / BMI / LTR / AKM / 校准）。

用法：
    python scan_sensors.py <lib64__hw__sensors.song.so | 任意 ELF>

只读字符串，不解析 ELF 头（直接当二进制扫）：
  - 芯片型号/厂商串（yas537、bmi160、ltr559、ak09911…）
  - 校准相关函数名（calc_ellipsoid、yas_cwg_update_mag…）
  - 传感器名字串（accelerometer、gyroscope、magnetic field、proximity…）
"""
import re
import sys

NEEDLES = [
    b"yas", b"YAS", b"bmi", b"BMI", b"ltr", b"LTR", b"akm", b"AKM", b"ak09911",
    b"calc_ellipsoid", b"yas_cwg", b"yas_cwm", b"solve3", b"calc_distortion",
    b"prepare_for_ellipsoid", b"Magnetic_Set_Delay", b"accelerometer",
    b"gyroscope", b"magnetic field", b"proximity", b"light",
]


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    data = open(sys.argv[1], "rb").read()
    hits = 0
    for pat in NEEDLES:
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            # 取所在 \0 串
            a = data.rfind(b"\0", max(0, i - 64), i) + 1
            e = data.find(b"\0", i)
            if e < 0:
                e = i + 64
            s = data[a:e]
            if 1 <= len(s) <= 96:
                try:
                    txt = s.decode("ascii")
                except UnicodeDecodeError:
                    txt = s.decode("latin-1")
                print("%-10s 0x%06x  %s" % (pat.decode(), a, txt))
                hits += 1
            start = i + 1
    print("# hits: %d" % hits)


if __name__ == "__main__":
    main()
