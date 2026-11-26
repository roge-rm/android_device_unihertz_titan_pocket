#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay the Aperture patch into build overrides, without editing the shared source.

On the 720x720 screen the preview sat in a short box above the bars and showed a tiny
frame. When the window is close to square (height/width under 1.5) the patch lets the
preview fill the full height, with the bars drawn over it on a translucent dark background.
Taller windows keep the stock layout. In photo mode the preview uses the photo's aspect
ratio, and a 1:1 photo ratio gives a square viewfinder and square photos.

The patch is the source of truth. It must apply with no fuzz to the shared source, and
every file it touches is written to the override folder, which holds nothing else.
"""
import pocket_paths
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TARGET = 'packages/apps/Aperture'
SOURCE = pocket_paths.platform_source()
BASE = SOURCE / TARGET
PATCH = ROOT / 'patches/android/0011-aperture-square-preview.patch'
OUTPUT = ROOT / 'artifacts/build-overrides/Aperture'
RECORD = ROOT / 'evidence/connectivity/aperture-patch.json'
ACTIVITY = 'app/src/main/java/org/lineageos/aperture/CameraActivity.kt'
# Parts of the patch the build relies on, checked in the patched files
EXPECT = {
    ACTIVITY: ['private fun updateSquareLayout(', 'mainLayout.addOnLayoutChangeListener',
               'previewResolutionSelector = null', 'private suspend fun updateViewFinderShape('],
    'app/src/main/java/org/lineageos/aperture/models/CameraConfiguration.kt': ['const val RATIO_1_1'],
    'app/src/main/res/values/strings.xml': ['name="aspect_ratio_1_1"'],
}


def patched_files(text):
    """Files the patch touches, relative to TARGET, checking each header pair matches."""
    old = re.findall(r'^--- a/(\S+)', text, re.M)
    new = re.findall(r'^\+\+\+ b/(\S+)', text, re.M)
    assert old and old == new, 'patch headers do not pair up'
    prefix = TARGET + '/'
    assert all(p.startswith(prefix) for p in new), 'patch touches files outside ' + TARGET
    names = [p[len(prefix):] for p in new]
    assert len(set(names)) == len(names), 'patch touches a file twice'
    return names


def main():
    h = lambda b: hashlib.sha256(b).hexdigest()
    text = PATCH.read_text()
    names = patched_files(text)
    originals = {n: (BASE / n).read_bytes() for n in names}

    with tempfile.TemporaryDirectory(prefix='aperture-patch-') as tmp:
        for n, data in originals.items():
            q = Path(tmp) / TARGET / n
            q.parent.mkdir(parents=True, exist_ok=True)
            q.write_bytes(data)
        subprocess.run(['patch', '--batch', '--fuzz=0', '--no-backup-if-mismatch', '-p1', '-d', tmp, '-i', str(PATCH)],
                       check=True, capture_output=True)
        modified = {n: (Path(tmp) / TARGET / n).read_bytes() for n in names}
        assert not [p for p in Path(tmp).rglob('*') if p.suffix in ('.rej', '.orig')], 'patch left rejects'

    for n, needles in EXPECT.items():
        assert n in modified, 'patch no longer touches ' + n
        for needle in needles:
            assert modified[n].decode().count(needle) == 1, f'{n}: {needle}'

    # The override folder holds only the patched files, as the build checks
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    for n, data in modified.items():
        p = OUTPUT / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    for n, data in originals.items():
        assert (BASE / n).read_bytes() == data, 'shared source changed: ' + n

    RECORD.write_text(json.dumps({'files': {n: {'original': h(originals[n]), 'modified': h(modified[n])} for n in names},
                                  'patch': str(PATCH.relative_to(ROOT)), 'replay_exact': True,
                                  'shared_source_modified': False, 'runtime_tested': False}, indent=2) + '\n')
    print(f'Aperture patch replays exactly over {len(names)} files; shared source unchanged')


if __name__ == '__main__':
    main()
