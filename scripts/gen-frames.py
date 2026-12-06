#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Regenerates web/src/proto/frames.ts from crates/saymore-core/src/frame.rs. With --check, fails if
the checked-in file is out of date."""
import re, sys, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
src = (root / 'crates/saymore-core/src/frame.rs').read_text()
out = ["// SPDX-License-Identifier: AGPL-3.0-only",
       "// Frame types and error codes. Generated from crates/saymore-core/src/frame.rs by",
       "// scripts/gen-frames.py; keep the two in step (the build checks this).", ""]
for n, t, v in re.findall(r'pub const ([A-Z_]+): (u8|u64|usize) = ([^;]+);', src):
    out.append(f"export const {n} = {v.replace('_', '').replace(' * ', '*')};")
text = "\n".join(out) + "\n"
target = root / 'web/src/proto/frames.ts'
if '--check' in sys.argv:
    sys.exit(0 if target.read_text() == text else "web/src/proto/frames.ts is stale: run scripts/gen-frames.py")
target.write_text(text)
