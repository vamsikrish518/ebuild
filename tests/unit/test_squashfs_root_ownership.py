# SPDX-License-Identifier: MIT
# Copyright (c) 2026 EoS Project

"""Files in a squashfs image must belong to root, not to the build user.

mksquashfs copies the owner of each source file unless it is told otherwise.
A rootfs built by an ordinary user therefore shipped /etc/shadow and every
binary owned by that user's uid. The tar format already stores root.
"""

import shutil
import subprocess
from types import SimpleNamespace

import pytest

from ebuild.system import image
from ebuild.system.image import ImageBuilder


def test_mksquashfs_is_asked_for_root_ownership(tmp_path, monkeypatch):
    commands = []

    def fake_run(cmd, **_kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(image, "IS_WINDOWS", False)
    monkeypatch.setattr(image, "_has_command", lambda _name: True)
    monkeypatch.setattr(image.subprocess, "run", fake_run)

    ImageBuilder(tmp_path).create(tmp_path / "rootfs", image_format="squashfs")

    (command,) = commands
    assert command[0] == "mksquashfs"
    assert "-all-root" in command


@pytest.mark.skipif(
    image.IS_WINDOWS or not shutil.which("mksquashfs") or not shutil.which("unsquashfs"),
    reason="needs squashfs-tools",
)
def test_files_in_the_image_belong_to_root(tmp_path):
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "etc" / "shadow").write_text("root:!:0:0:99999:7:::\n")

    output = ImageBuilder(tmp_path).create(rootfs, image_format="squashfs")

    listing = subprocess.run(
        ["unsquashfs", "-lln", str(output)], capture_output=True, text=True, check=True)
    (shadow,) = [ln for ln in listing.stdout.splitlines() if ln.endswith("etc/shadow")]
    assert shadow.split()[1] == "0/0"
