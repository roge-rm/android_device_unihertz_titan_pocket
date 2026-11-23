#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare and replay-check the keyguard PIN keyboard digits, without editing baseline.

The keyboard has no number row, so its digits come from the key map's number: column.
KeyguardPinBasedInputView.onKeyDown only knew the digit and numpad keycodes. The patch
adds the event.getNumber() check stock MtkSystemUI has (evidence/keyguard-pin).
"""
import pocket_paths
import difflib
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TARGET = 'frameworks/base'
BASE = pocket_paths.platform_source() / TARGET
PATCH = ROOT / 'patches/android/0009-pocket-keyguard-pin-keyboard.patch'
OUTPUT = ROOT / 'artifacts/build-overrides/frameworks-base-systemui'
RECORD = ROOT / 'evidence/connectivity/keyguard-pin-patch.json'
VIEW = 'packages/SystemUI/src/com/android/keyguard/KeyguardPinBasedInputView.java'
ANCHOR = '        return super.onKeyDown(keyCode, event);\n'
ADDED = ('        // The keyboard has no number row, its digits come from the key map\'s number: column.\n'
         '        int mapped = event.getNumber() - \'0\';\n'
         '        if (mapped >= 0 && mapped <= 9) {\n'
         '            performNumberClick(mapped);\n'
         '            return true;\n'
         '        }\n')


def main():
    old = (BASE / VIEW).read_text()
    assert old.count(ANCHOR) == 1
    new = old.replace(ANCHOR, ADDED + ANCHOR)
    p = OUTPUT / VIEW
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(new)
    full = TARGET + '/' + VIEW
    diff = difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile='a/' + full, tofile='b/' + full)
    PATCH.write_text(''.join(diff))
    with tempfile.TemporaryDirectory(prefix='keyguard-pin-patch-') as tmp:
        q = Path(tmp) / TARGET / VIEW
        q.parent.mkdir(parents=True)
        q.write_text(old)
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-d', tmp, '-i', str(PATCH)], check=True, capture_output=True)
        assert q.read_text() == new
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()
    RECORD.write_text(json.dumps({'files': {VIEW: {'original': h(old), 'modified': h(new)}},
                                  'patch': str(PATCH.relative_to(ROOT)), 'replay_exact': True,
                                  'shared_source_modified': False, 'runtime_tested': False}, indent=2) + '\n')
    print('keyguard PIN keyboard patch replays exactly; shared source unchanged')


if __name__ == '__main__':
    main()
