#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.join(ROOT, "ha_service_guard")
DIST_DIR = os.path.join(ROOT, "dist")

EXCLUDE_DIRS = {"__pycache__", "logs", "run", "dist", ".git"}
EXCLUDE_FILES = {"config.json"}
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".tmp")


def _load_info() -> dict:
    with open(os.path.join(PLUGIN_DIR, "info.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def build(output: str = None) -> str:
    info = _load_info()
    name = str(info["name"])
    version = str(info.get("versions", "0"))
    if os.path.basename(PLUGIN_DIR) != name:
        raise SystemExit("info.json name 与顶层目录名不一致: {} != {}".format(name, os.path.basename(PLUGIN_DIR)))

    os.makedirs(DIST_DIR, exist_ok=True)
    target = output or os.path.join(DIST_DIR, "{}-{}.zip".format(name, version))
    target = os.path.abspath(target)
    if os.path.exists(target):
        os.unlink(target)

    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        root_entry = zipfile.ZipInfo(name + "/")
        root_entry.create_system = 3  # Unix file attributes
        root_entry.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
        zf.writestr(root_entry, b"")
        for current, dirs, files in os.walk(PLUGIN_DIR):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
            for filename in sorted(files):
                if filename in EXCLUDE_FILES or filename.endswith(EXCLUDE_SUFFIXES):
                    continue
                source = os.path.join(current, filename)
                rel = os.path.relpath(source, PLUGIN_DIR)
                arcname = os.path.join(name, rel)
                zf.write(source, arcname)

    digest = hashlib.sha256()
    with open(target, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    print("package: {}".format(target))
    print("sha256:  {}".format(digest.hexdigest()))
    return target


if __name__ == "__main__":
    build()
