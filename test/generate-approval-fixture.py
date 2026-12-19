"""Write the synthetic approval fixture. Pass the ai-rules PR 648 checkout as argv[1]."""

import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, sys.argv[1])
from approval_record import issue

seed = hashlib.sha256(b"synthetic approval fixture").digest()
record = issue(
    Ed25519PrivateKey.from_private_bytes(seed),
    rec_id="fixture-approval", kind="typed", claude_msg_id="",
    said_at="2030-01-01T08:00:00.123456+08:00", issued_at="2030-01-01T00:00:01+00:00",
    expires_at="2030-01-01T01:00:00+00:00", targets=["fixture-target", "révision"],
    steps=["check", "publish"], words='Yes, review “café” 🐨.\nNext line.', key_id="fixture",
    extra={"channel": "fixture", "chat": "fixture:private", "msg_ref": "fixture:message",
           "request_id": "fixture-request", "taken_by": "codex", "asked_by": "codex",
           "said_at_awst": "2030-01-01 08:00 AWST", "expires_at_awst": "2030-01-01 09:00 AWST",
           "question": "Check the draft?", "extension": {"10": "ten", "2": "two", "𐀀": "first astral", "\ue000": "BMP"}},
)
Path(__file__).with_name("approval-record.fixture.json").write_text(
    json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
)
