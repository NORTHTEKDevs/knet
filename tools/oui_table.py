# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Writes the table of device makers at the end of src/tools.kry.

The first three bytes of a hardware address say who made the device. The IEEE publishes the list of
these assignments: https://standards-oui.ieee.org/oui/oui.csv
knet carries the common makers of home devices only. Download that file, then:

    python -I tools/oui_table.py <oui.csv> src/tools.kry

Everything from the line "// --- makers ---" to the end of the file is replaced. The date written
there is the day the .csv file was last changed, or the one given with --read YYYY-MM-DD. To carry
another maker, add it to MAKERS.
"""
import argparse
import csv
import datetime
import os
import re
import sys

# name shown -> how the name of the organisation in the list starts (a pattern, any case)
MAKERS = [
    ("Apple", "Apple, Inc"), ("Samsung", "Samsung Electronics"), ("Google", "Google, Inc"), ("Amazon", "Amazon Technologies"),
    ("Microsoft", "Microsoft"), ("Intel", "Intel Corporate"), ("TP-Link", "TP-Link|TP-LINK"), ("Netgear", "NETGEAR"), ("ASUS", "ASUSTek"), ("D-Link", "D-Link"),
    ("Linksys", "Belkin|Linksys"), ("Ubiquiti", "Ubiquiti"), ("eero", "eero inc"), ("Arris", "ARRIS|CommScope"), ("Sony", "Sony Interactive|Sony Corporation"),
    ("Nintendo", "Nintendo"), ("LG", "LG Electronics|LG Innotek"), ("Roku", "Roku"), ("Sonos", "Sonos"), ("HP", "HP Inc|Hewlett Packard$"), ("Dell", "Dell Inc"),
    ("Lenovo", "Lenovo"), ("Xiaomi", "Xiaomi|Beijing Xiaomi"), ("OnePlus", "OnePlus"), ("Motorola", "Motorola Mobility"),
    ("Raspberry Pi", "Raspberry Pi"), ("Espressif (smart home)", "Espressif"), ("Tuya (smart home)", "Tuya Smart"), ("Canon", "CANON"), ("Epson", "Seiko Epson"),
    ("Brother", "Brother Industries"), ("Realtek", "REALTEK"), ("Liteon", "Liteon|LITE-ON"), ("AzureWave", "AzureWave"), ("Murata", "Murata"), ("Vizio", "Vizio"),
    ("Philips Hue", "Signify|Philips Lighting"), ("Ring", "Ring LLC"), ("Sagemcom", "Sagemcom"), ("Vantiva", "Vantiva|Technicolor"), ("Zyxel", "Zyxel"), ("VMware", "VMware"),
]
MARK = "// --- makers ---"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("file")
    ap.add_argument("--read", help="the day the list was downloaded")
    a = ap.parse_args()
    day = a.read or datetime.date.fromtimestamp(os.path.getmtime(a.csv)).isoformat()

    got = [[] for _ in MAKERS]
    with open(a.csv, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            for i, (_, pattern) in enumerate(MAKERS):
                if re.match("(?i)(?:" + pattern + ")", row["Organization Name"]):
                    got[i].append(row["Assignment"])
                    break
    empty = [name for (name, _), found in zip(MAKERS, got) if not found]
    if empty:
        sys.exit("nothing found for " + ", ".join(empty) + ": is this the IEEE list?")

    out = [MARK + "---------------------------------------------------------------", "",
           "// The first three bytes of a hardware address, from the IEEE registry of",
           "// assignments (standards-oui.ieee.org/oui/oui.csv, read %s), common" % day,
           "// makers only. tools/oui_table.py writes this part.", "",
           "fn tools_maker(key: str) -> str {"]
    for i, (name, _) in enumerate(MAKERS):
        out.append('    if contains(tools_oui_%d(), key) { return "%s" }' % (i, name))
    out += ['    return ""', "}", ""]
    for i, found in enumerate(got):
        out.append('fn tools_oui_%d() -> str { return " %s " }' % (i, " ".join(sorted(found))))

    with open(a.file, "rb") as f:
        text = f.read().decode("utf-8")
    end = "\r\n" if "\r\n" in text else "\n"
    text = text.replace("\r\n", "\n")
    if MARK not in text:
        sys.exit(a.file + " has no line " + MARK)
    text = text[:text.index(MARK)].rstrip() + "\n\n" + "\n".join(out) + "\n"
    with open(a.file, "wb") as f:
        f.write(text.replace("\n", end).encode("utf-8"))
    print("%s: %d makers, %d assignments" % (a.file, len(MAKERS), sum(map(len, got))))


if __name__ == "__main__":
    main()
