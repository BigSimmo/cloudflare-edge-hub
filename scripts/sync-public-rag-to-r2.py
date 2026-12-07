#!/usr/bin/env python3
"""Fail-closed sync of BUCKET_1 (public_only) clinical references to R2 + AI Search.

Default mode is --dry-run (never uploads). Passing --apply is required to upload
verified BUCKET_1 documents to R2 (and optionally AI Search via --sync-ai-search).

HARD LINES:
- Only BUCKET_1 (public_only) documents from inbox_public, manifest-verified
  BUCKET_1 outputs, or --from-router (guidelines_router.json + library/) may
  ever be considered.
- Hard-aborts (non-zero exit, zero uploads) on any BUCKET_2, BUCKET_3,
  health.wa.gov.au, WA Health internal SOP markers, UMRN, PSOLIS, WebPAS,
  Medicare numbers, or patient identifiers (unless --skip-flagged is passed with
  --from-router, which logs rule names and skips flagged entries without upload).
- Never prints document excerpts, PHI, or secrets.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

DEFAULT_INBOX_PUBLIC = Path(
    r"C:\Users\joshs\.gemini\antigravity\scratch\clinical-ocr-pipeline\inbox_public"
)
DEFAULT_PIPELINE_ROOT = Path(
    r"C:\Users\joshs\.gemini\antigravity\scratch\clinical-ocr-pipeline"
)
DEFAULT_ROUTER_JSON = (
    DEFAULT_PIPELINE_ROOT / "output_clinical_library" / "guidelines_router.json"
)
DEFAULT_HEADLESS_CORPUS = DEFAULT_PIPELINE_ROOT / "_headless_run" / "merged_corpus"
DEFAULT_ZOTERO_PUBLIC = Path(r"C:\Users\joshs\Tools\zotero-search\public_exports")
DEFAULT_BUCKET = "josh-public-rag"
DEFAULT_PREFIX = "public-rag/"
DEFAULT_AI_SEARCH_INSTANCE = "josh-public-rag"
DEFAULT_AI_SEARCH_NAMESPACE = "default"

ALLOWED_EXTENSIONS = {".pdf", ".md", ".txt", ".html", ".htm", ".docx", ".pptx", ".csv"}
IGNORED_DROPZONE_FILES = {"README_DROP_FILES_HERE.txt", ".gitkeep", "desktop.ini", "Thumbs.db"}

BUCKET_1 = "BUCKET_1_PUBLIC_LITERATURE_COLAB_OK"

# Fail-closed privacy / WA Health / PHI rules (rule_name, compiled regex).
# Only rule names are ever logged on match — matched text is NEVER printed.
HARD_ABORT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("bucket_2_marker", re.compile(r"\bBUCKET_2(?:_[A-Z0-9_]+)?\b", re.IGNORECASE)),
    ("bucket_3_marker", re.compile(r"\bBUCKET_3(?:_[A-Z0-9_]+)?\b", re.IGNORECASE)),
    ("wa_health_domain", re.compile(r"health\.wa\.gov\.au", re.IGNORECASE)),
    ("wa_health_label", re.compile(r"\bWA\s+Health\b", re.IGNORECASE)),
    (
        "wa_health_service",
        re.compile(
            r"\b(?:East Metropolitan Health Service|South Metropolitan Health Service|"
            r"North Metropolitan Health Service|Child and Adolescent Health Service|"
            r"WA Country Health Service|Royal Perth Hospital|Fiona Stanley Hospital|"
            r"Armadale Kalamunda|King Edward Memorial|Perth Children['’]?s Hospital|"
            r"Sir Charles Gairdner|Graylands Hospital|Bentley Health|Fremantle Hospital|"
            r"Joondalup Health|EMHS|SMHS|NMHS|RPBG|AKG|FSFHG|CAHS|WACHS|CAMHS|KEMH|RKPG|SCGH|WNHS)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "wa_hospital_doc_suffix",
        re.compile(r"_(?:PHC|FSH|RPH|PCH|KEMH|CAMHS|RKPG|AKG|SCGH|WNHS)__", re.IGNORECASE),
    ),
    (
        "internal_sop_marker",
        re.compile(
            r"\b(?:Standard Operating Procedure|Document Control|"
            r"For Internal Use Only|WA Health Internal|Hospital SOP)\b",
            re.IGNORECASE,
        ),
    ),
    ("umrn_identifier", re.compile(r"\b(?:UMRN|MRN)\b", re.IGNORECASE)),
    ("psolis_system", re.compile(r"\bPSOLIS\b", re.IGNORECASE)),
    ("webpas_system", re.compile(r"\bWebPAS\b", re.IGNORECASE)),
    (
        "medicare_number",
        re.compile(
            r"\bMedicare\s*(?:No|Number|#)?\.?\s*[:#-]?\s*(?:\d[\s-]?){9,11}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "patient_identifier",
        re.compile(
            r"(?:\bPatient\s+(?:Name|DOB|Details|ID|Record)\s*[:#]|\bDate\s+of\s+Birth\s*[:#]|"
            r"\b(?:GP\s+Referral|Progress\s+Note|Mental\s+State\s+Examination\s+for|"
            r"Confidential\s*[-–]\s*Patient|Discharge\s+Summary\s+for|Dear\s+Dr)\b)",
            re.IGNORECASE,
        ),
    ),
]

_CLOUD_PLACEHOLDER_ATTRS = 0x1000 | 0x400000 | 0x40000
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF


@dataclass(frozen=True)
class CandidateFile:
    source_path: Path
    r2_key: str
    size_bytes: int
    sha256: str
    source_kind: str
    doc_id: str = ""
    title: str = ""
    organisation: str = ""
    jurisdiction: str = ""
    doc_type: str = ""


class PrivacyAbortError(RuntimeError):
    """Raised whenever any privacy rule or unreadable/non-BUCKET_1 item is found."""


def is_windows_cloud_placeholder(path: Path) -> bool:
    if os.name != "nt":
        return False
    try:
        get_attrs = ctypes.windll.kernel32.GetFileAttributesW
        get_attrs.argtypes = [ctypes.c_wchar_p]
        get_attrs.restype = ctypes.c_uint32
        attrs = int(get_attrs(str(path)))
    except Exception:
        return False
    if attrs == _INVALID_FILE_ATTRIBUTES:
        return False
    return bool(attrs & _CLOUD_PLACEHOLDER_ATTRS)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_text_for_screening(path: Path) -> str:
    """Extract text for privacy screening; fail closed on unreadable binary docs."""
    ext = path.suffix.lower()
    if ext in {".md", ".txt", ".html", ".htm", ".csv", ".json"}:
        return path.read_text(encoding="utf-8", errors="replace")

    if ext == ".pdf":
        try:
            import fitz  # PyMuPDF
        except ImportError as exc:
            raise PrivacyAbortError(
                f"Cannot screen PDF without PyMuPDF (fitz) installed: {path.name}"
            ) from exc
        doc = fitz.open(path)
        try:
            if doc.is_encrypted:
                raise PrivacyAbortError(f"Encrypted PDF cannot be verified public: {path.name}")
            pages_text = [page.get_text("text") for page in doc]
        finally:
            doc.close()
        text = "\n".join(pages_text).strip()
        if len(text) < 20:
            raise PrivacyAbortError(
                f"PDF has insufficient extractable text (<20 chars; possible unscreened scan): {path.name}"
            )
        return text

    if ext in {".docx", ".pptx"}:
        parts: list[str] = []
        with zipfile.ZipFile(path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".xml") and (
                    name.startswith("word/") or name.startswith("ppt/")
                ):
                    raw_xml = zf.read(name)
                    root = ElementTree.fromstring(raw_xml)
                    parts.append(" ".join(t.strip() for t in root.itertext() if t.strip()))
        text = "\n".join(parts).strip()
        if not text:
            raise PrivacyAbortError(f"Empty Office XML document rejected fail-closed: {path.name}")
        return text

    raise PrivacyAbortError(f"Unsupported file extension for public RAG sync: {path.name}")


def screen_text_and_path(path: Path, extra_metadata: str = "") -> None:
    """Hard-abort with PrivacyAbortError if path, metadata, or content matches forbidden markers."""
    if is_windows_cloud_placeholder(path):
        raise PrivacyAbortError(f"Unhydrated cloud placeholder rejected fail-closed: {path.name}")

    path_str = str(path)
    if "inbox_offline_local" in path_str.lower():
        raise PrivacyAbortError(f"Forbidden offline/local path: {path.name}")

    content = extract_text_for_screening(path)
    combined_subjects = [path.name, path_str, extra_metadata, content]
    hits: list[str] = []
    for subject in combined_subjects:
        if not subject:
            continue
        for rule_name, pattern in HARD_ABORT_PATTERNS:
            if pattern.search(subject) and rule_name not in hits:
                hits.append(rule_name)

    if hits:
        raise PrivacyAbortError(
            f"Privacy hard-abort on '{path.name}': matched rules {', '.join(hits)}"
        )


def collect_from_inbox(inbox_dir: Path, prefix: str) -> list[CandidateFile]:
    if not inbox_dir.exists():
        return []
    candidates: list[CandidateFile] = []
    for p in sorted(inbox_dir.rglob("*")):
        if not p.is_file():
            continue
        if p.parent == inbox_dir and p.name in IGNORED_DROPZONE_FILES:
            continue
        if p.suffix.lower() not in ALLOWED_EXTENSIONS:
            raise PrivacyAbortError(f"Disallowed file type in public inbox: {p.name}")
        screen_text_and_path(p)
        rel = p.relative_to(inbox_dir).as_posix()
        key = f"{prefix.rstrip('/')}/inbox/{rel}"
        candidates.append(
            CandidateFile(
                source_path=p,
                r2_key=key,
                size_bytes=p.stat().st_size,
                sha256=sha256_file(p),
                source_kind="inbox_public",
            )
        )
    return candidates


def resolve_library_root(router_path: Path, explicit_root: Path | None) -> Path:
    if explicit_root is not None:
        return explicit_root
    local_lib = router_path.parent / "library"
    if local_lib.is_dir() and any(local_lib.iterdir()):
        return router_path.parent
    if (DEFAULT_HEADLESS_CORPUS / "library").is_dir():
        return DEFAULT_HEADLESS_CORPUS
    return router_path.parent


def collect_from_router(
    router_path: Path,
    library_root: Path,
    prefix: str,
    limit: int | None,
    doc_types: set[str] | None,
    skip_flagged: bool,
    flagged_log: list[dict[str, str]],
) -> list[CandidateFile]:
    """Collect verified BUCKET_1 verbatim markdown docs from guidelines_router.json + library/."""
    data = json.loads(router_path.read_text(encoding="utf-8"))
    documents = data.get("documents")
    if not isinstance(documents, list):
        raise ValueError(f"Invalid guidelines_router.json format: {router_path}")

    candidates: list[CandidateFile] = []
    for doc in documents:
        if not isinstance(doc, dict):
            continue
        if str(doc.get("privacy_bucket") or "").strip() != BUCKET_1:
            continue

        doc_type = str(doc.get("doc_type") or "").strip()
        if doc_types and doc_type not in doc_types:
            continue

        doc_id = str(doc.get("doc_id") or "").strip()
        if not doc_id:
            continue
        rel = str(doc.get("verbatim_md") or "").strip()
        if not rel:
            continue

        target = (library_root / rel).resolve()
        if not target.is_file():
            if skip_flagged:
                flagged_log.append({"doc_id": doc_id, "reason": "missing_verbatim_md"})
                continue
            raise PrivacyAbortError(f"Missing router BUCKET_1 markdown file: {rel}")

        title = str(doc.get("title") or doc_id).strip()
        org = str(doc.get("organisation") or "").strip()
        jurisdiction = str(doc.get("jurisdiction") or "").strip()
        meta = f"{doc_id} {title} {org} {jurisdiction} {doc_type}"

        try:
            screen_text_and_path(target, extra_metadata=meta)
        except PrivacyAbortError as exc:
            if skip_flagged:
                flagged_log.append({"doc_id": doc_id, "reason": str(exc)})
                continue
            raise

        candidates.append(
            CandidateFile(
                source_path=target,
                r2_key=f"{prefix.rstrip('/')}/router/{doc_id}.md",
                size_bytes=target.stat().st_size,
                sha256=sha256_file(target),
                source_kind="router_bucket_1",
                doc_id=doc_id,
                title=title,
                organisation=org,
                jurisdiction=jurisdiction,
                doc_type=doc_type,
            )
        )
        if limit is not None and len(candidates) >= limit:
            break

    return candidates


def collect_from_manifest(
    manifest_path: Path, pipeline_root: Path, prefix: str
) -> list[CandidateFile]:
    """Collect ONLY explicitly verified BUCKET_1 outputs from a pipeline manifest JSON."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidates: list[CandidateFile] = []

    if isinstance(data, dict) and isinstance(data.get("documents"), list):
        lib_root = resolve_library_root(manifest_path, None)
        flagged: list[dict[str, str]] = []
        return collect_from_router(
            router_path=manifest_path,
            library_root=lib_root,
            prefix=prefix,
            limit=None,
            doc_types=None,
            skip_flagged=False,
            flagged_log=flagged,
        )

    if isinstance(data, dict) and isinstance(data.get("records"), list):
        for rec in data["records"]:
            if not isinstance(rec, dict):
                continue
            bucket = str(rec.get("bucket") or "").strip()
            if bucket != BUCKET_1:
                continue
            if rec.get("phi_hits") or rec.get("error") or rec.get("quarantine_reason"):
                raise PrivacyAbortError(
                    f"Contradictory BUCKET_1 record in manifest: {rec.get('filename', 'unknown')}"
                )
            if rec.get("cloud_placeholder") is True or rec.get("inspection_mode") != "full_content":
                raise PrivacyAbortError(
                    f"Uninspected BUCKET_1 record in manifest: {rec.get('filename', 'unknown')}"
                )
            raw_path = Path(str(rec.get("path") or ""))
            if not raw_path.is_absolute():
                raw_path = (pipeline_root / raw_path).resolve()
            if not raw_path.is_file():
                raise PrivacyAbortError(f"Manifest BUCKET_1 file missing on disk: {raw_path.name}")
            screen_text_and_path(raw_path)
            candidates.append(
                CandidateFile(
                    source_path=raw_path,
                    r2_key=f"{prefix.rstrip('/')}/preflight/{raw_path.name}",
                    size_bytes=raw_path.stat().st_size,
                    sha256=sha256_file(raw_path),
                    source_kind="manifest_bucket_1",
                )
            )
        return candidates

    raise ValueError(f"Unrecognized manifest JSON structure: {manifest_path}")


def collect_zotero_public(zotero_dir: Path, prefix: str) -> list[CandidateFile]:
    if not zotero_dir.exists():
        return []
    candidates: list[CandidateFile] = []
    for p in sorted(zotero_dir.rglob("*")):
        if not p.is_file() or p.name in IGNORED_DROPZONE_FILES:
            continue
        if p.suffix.lower() not in ALLOWED_EXTENSIONS:
            raise PrivacyAbortError(f"Disallowed file type in Zotero public export: {p.name}")
        screen_text_and_path(p)
        rel = p.relative_to(zotero_dir).as_posix()
        candidates.append(
            CandidateFile(
                source_path=p,
                r2_key=f"{prefix.rstrip('/')}/zotero-public/{rel}",
                size_bytes=p.stat().st_size,
                sha256=sha256_file(p),
                source_kind="zotero_public",
            )
        )
    return candidates


def upload_to_r2(cf_bin: str, bucket: str, item: CandidateFile) -> None:
    mime, _ = mimetypes.guess_type(item.source_path.name)
    content_type = mime or ("text/markdown; charset=utf-8" if item.source_path.suffix == ".md" else "application/octet-stream")
    cmd = [
        cf_bin,
        "r2",
        "buckets",
        "objects",
        "upload",
        item.r2_key,
        "--bucket-name",
        bucket,
        "--file",
        str(item.source_path),
        "--content-type",
        content_type,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(
            f"cf R2 upload failed for '{item.r2_key}' (exit={res.returncode}): {res.stderr.strip()}"
        )


def ai_search_item_key(item: CandidateFile) -> str:
    raw = f"{item.doc_id or item.source_path.stem}{item.source_path.suffix}"
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw)[:120]


def list_existing_r2_sizes(cf_bin: str, bucket: str, prefix: str) -> dict[str, int]:
    """Return {r2_key: size_bytes} for existing objects under prefix."""
    sizes: dict[str, int] = {}
    start_after: str | None = None
    for _ in range(50):
        cmd = [
            cf_bin,
            "r2",
            "buckets",
            "objects",
            "list",
            "--bucket-name",
            bucket,
            "--prefix",
            prefix,
            "--per-page",
            "100",
        ]
        if start_after:
            cmd.extend(["--start-after", start_after])
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            break
        try:
            rows = json.loads(res.stdout or "[]")
        except json.JSONDecodeError:
            break
        if not isinstance(rows, list) or not rows:
            break
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("key"), str):
                sizes[row["key"]] = int(row.get("size") or -1)
        if len(rows) < 100:
            break
        last_key = rows[-1].get("key")
        if not isinstance(last_key, str) or last_key == start_after:
            break
        start_after = last_key
    return sizes


def list_existing_ai_search_statuses(
    cf_bin: str, instance_id: str, namespace: str
) -> dict[str, str]:
    """Return {item_key: status} for existing AI Search items."""
    statuses: dict[str, str] = {}
    for page in range(1, 50):
        cmd = [
            cf_bin,
            "ai-search",
            "items",
            "list",
            "--id",
            instance_id,
            "--name",
            namespace,
            "--per-page",
            "50",
            "--page",
            str(page),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            break
        try:
            rows = json.loads(res.stdout or "[]")
        except json.JSONDecodeError:
            break
        if not isinstance(rows, list) or not rows:
            break
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("key"), str):
                statuses[row["key"]] = str(row.get("status") or "")
        if len(rows) < 50:
            break
    return statuses


def upload_to_ai_search(
    cf_bin: str,
    instance_id: str,
    namespace: str,
    item: CandidateFile,
    staged_dir: Path,
) -> dict[str, object]:
    """Upload markdown document to managed AI Search with unique safe filename and metadata."""
    safe_name = ai_search_item_key(item)
    staged_path = staged_dir / safe_name
    staged_path.write_bytes(item.source_path.read_bytes())
    metadata = {
        "doc_id": item.doc_id or item.source_path.stem,
        "title": (item.title or item.source_path.stem)[:120],
        "organisation": item.organisation[:80],
        "jurisdiction": item.jurisdiction[:80],
        "privacy_bucket": BUCKET_1,
        "r2_key": item.r2_key,
        "sha256": item.sha256,
    }
    cmd = [
        cf_bin,
        "ai-search",
        "items",
        "upload",
        instance_id,
        "--name",
        namespace,
        "--file",
        str(staged_path),
        "--metadata",
        json.dumps(metadata, separators=(",", ":")),
    ]
    last_err = ""
    try:
        for attempt in range(3):
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode == 0:
                try:
                    return json.loads(res.stdout)
                except json.JSONDecodeError:
                    return {"raw": res.stdout.strip()}
            last_err = f"exit={res.returncode}: {res.stderr.strip()} {res.stdout.strip()}"
            if attempt < 2:
                time.sleep(4.0 * (attempt + 1))
    finally:
        staged_path.unlink(missing_ok=True)
    raise RuntimeError(f"cf ai-search items upload failed for '{safe_name}' ({last_err})")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sync ONLY verified BUCKET_1 (public_only) documents to R2 josh-public-rag."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate privacy and report eligible files without uploading (default).",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Upload verified BUCKET_1 files to R2 (and AI Search if enabled) via `cf` CLI.",
    )
    parser.add_argument("--inbox-dir", type=Path, default=DEFAULT_INBOX_PUBLIC)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--pipeline-root", type=Path, default=DEFAULT_PIPELINE_ROOT)
    parser.add_argument(
        "--from-router",
        action="store_true",
        help="Read verified BUCKET_1 markdown docs from guidelines_router.json + library/.",
    )
    parser.add_argument("--router-json", type=Path, default=DEFAULT_ROUTER_JSON)
    parser.add_argument("--library-root", type=Path, default=None)
    parser.add_argument(
        "--doc-type",
        action="append",
        default=None,
        help="Optional doc_type filter for --from-router (e.g. international_reference).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Cap number of router docs synced (defaults to 30 when --from-router is set).",
    )
    parser.add_argument(
        "--skip-flagged",
        action="store_true",
        help="With --from-router, log rule names and skip flagged BUCKET_1 entries cleanly.",
    )
    parser.add_argument(
        "--sync-ai-search",
        action="store_true",
        help="On --apply, also upload each verified file to Cloudflare AI Search.",
    )
    parser.add_argument("--ai-search-instance", default=DEFAULT_AI_SEARCH_INSTANCE)
    parser.add_argument("--ai-search-namespace", default=DEFAULT_AI_SEARCH_NAMESPACE)
    parser.add_argument(
        "--delay-seconds",
        type=float,
        default=1.5,
        help="Delay between AI Search uploads to avoid Vectorize rate limits (default: 1.5s).",
    )
    parser.add_argument(
        "--include-zotero-public",
        action="store_true",
        default=False,
        help="Also screen and include public Zotero exports (off by default).",
    )
    parser.add_argument("--zotero-public-dir", type=Path, default=DEFAULT_ZOTERO_PUBLIC)
    parser.add_argument("--bucket", default=DEFAULT_BUCKET)
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    apply_mode = bool(args.apply)
    flagged_log: list[dict[str, str]] = []

    try:
        candidates: list[CandidateFile] = []
        candidates.extend(collect_from_inbox(args.inbox_dir, args.prefix))
        if args.manifest is not None:
            candidates.extend(
                collect_from_manifest(args.manifest, args.pipeline_root, args.prefix)
            )
        if args.from_router:
            lib_root = resolve_library_root(args.router_json, args.library_root)
            limit = args.limit if args.limit is not None else 30
            doc_types = set(args.doc_type) if args.doc_type else {"international_reference"}
            candidates.extend(
                collect_from_router(
                    router_path=args.router_json,
                    library_root=lib_root,
                    prefix=args.prefix,
                    limit=limit,
                    doc_types=doc_types,
                    skip_flagged=bool(args.skip_flagged),
                    flagged_log=flagged_log,
                )
            )
        if args.include_zotero_public:
            candidates.extend(collect_zotero_public(args.zotero_public_dir, args.prefix))
    except PrivacyAbortError as exc:
        print(f"PRIVACY_ABORT: {exc}", file=sys.stderr)
        return 2

    total_bytes = sum(c.size_bytes for c in candidates)
    summary: dict[str, object] = {
        "mode": "apply" if apply_mode else "dry-run",
        "bucket": args.bucket,
        "prefix": args.prefix,
        "from_router": bool(args.from_router),
        "include_zotero_public": bool(args.include_zotero_public),
        "eligible_count": len(candidates),
        "eligible_bytes": total_bytes,
        "skipped_flagged_count": len(flagged_log),
        "skipped_flagged": flagged_log[:25],
        "uploaded_count": 0,
        "ai_search_uploaded_count": 0,
        "files": [
            {
                "r2_key": c.r2_key,
                "size_bytes": c.size_bytes,
                "sha256": c.sha256,
                "source_kind": c.source_kind,
                "doc_id": c.doc_id,
            }
            for c in candidates
        ],
    }

    if not apply_mode:
        print(json.dumps(summary, indent=2))
        return 0

    cf_bin = shutil.which("cf") or shutil.which("cf.cmd")
    if not cf_bin:
        print("ERROR: `cf` CLI not found on PATH.", file=sys.stderr)
        return 3

    import tempfile

    existing_r2 = list_existing_r2_sizes(cf_bin, args.bucket, args.prefix)
    existing_ais = (
        list_existing_ai_search_statuses(
            cf_bin, args.ai_search_instance, args.ai_search_namespace
        )
        if args.sync_ai_search
        else {}
    )

    r2_uploaded = 0
    r2_skipped = 0
    ai_uploaded = 0
    ai_skipped = 0
    with tempfile.TemporaryDirectory(prefix="pubrag_ais_") as tmpdir:
        staged_dir = Path(tmpdir)
        for item in candidates:
            if existing_r2.get(item.r2_key) == item.size_bytes:
                r2_skipped += 1
            else:
                upload_to_r2(cf_bin, args.bucket, item)
                r2_uploaded += 1
            if args.sync_ai_search:
                ais_key = ai_search_item_key(item)
                if existing_ais.get(ais_key) == "completed":
                    ai_skipped += 1
                else:
                    upload_to_ai_search(
                        cf_bin,
                        args.ai_search_instance,
                        args.ai_search_namespace,
                        item,
                        staged_dir,
                    )
                    ai_uploaded += 1
                    if args.delay_seconds > 0:
                        time.sleep(args.delay_seconds)

    summary["uploaded_count"] = r2_uploaded
    summary["r2_skipped_existing"] = r2_skipped
    summary["ai_search_uploaded_count"] = ai_uploaded
    summary["ai_search_skipped_existing"] = ai_skipped
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
