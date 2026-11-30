"""Immutable, administrator-published rules and DOCX templates per Assistant.

Blobs live in a separate database, never in conversational memory or a tool workspace.
Model-facing code receives only resolved, hash-verified snapshots and rendered bytes.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET

from docx import Document

from mimi.models.identity import Actor
from mimi.storage.sqlite import db_connection, initialize, transaction

_TASK = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_PLACEHOLDER = re.compile(r"\{\{([A-Za-z][A-Za-z0-9_]{0,63})\}\}")
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_MAX_DOCX = 8 * 1024 * 1024
_SCHEMA = """
CREATE TABLE artifact_versions (
  version_id TEXT PRIMARY KEY,
  task_type TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('rule','template')),
  version INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  source TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  blob BLOB NOT NULL,
  UNIQUE(task_type,kind,version)
);
CREATE TRIGGER immutable_artifact_update BEFORE UPDATE ON artifact_versions
BEGIN SELECT RAISE(ABORT,'artifact versions are immutable'); END;
CREATE TRIGGER immutable_artifact_delete BEFORE DELETE ON artifact_versions
BEGIN SELECT RAISE(ABORT,'artifact versions are immutable'); END;
CREATE TABLE active_tasks (
  task_type TEXT PRIMARY KEY,
  rule_id TEXT NOT NULL REFERENCES artifact_versions(version_id),
  template_id TEXT REFERENCES artifact_versions(version_id),
  revision INTEGER NOT NULL,
  activated_by TEXT NOT NULL,
  activated_at INTEGER NOT NULL
);
"""


@dataclass(frozen=True, slots=True)
class ArtifactVersion:
    version_id: str
    task_type: str
    kind: str
    version: int
    created_by: str
    created_at: int
    source: str
    sha256: str


@dataclass(frozen=True, slots=True)
class FixedTask:
    assistant_id: str
    task_type: str
    revision: int
    rule: ArtifactVersion
    template: ArtifactVersion | None
    text: str
    required_headings: tuple[str, ...]
    placeholders: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RenderedDocument:
    content: bytes
    task: FixedTask
    sha256: str


def validate_docx(blob: bytes) -> None:
    """Reject zip bombs, active/external content and malformed OOXML before parsing."""
    if not isinstance(blob, bytes) or not 1 <= len(blob) <= _MAX_DOCX:
        raise ValueError("DOCX exceeds the 8 MiB upload limit")
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            infos = archive.infolist()
            names = [item.filename for item in infos]
            if len(infos) > 512 or len(set(names)) != len(names):
                raise ValueError("invalid DOCX package entries")
            if not {"[Content_Types].xml", "_rels/.rels", "word/document.xml"} <= set(names):
                raise ValueError("DOCX package is missing required parts")
            if sum(item.file_size for item in infos) > 32 * 1024 * 1024:
                raise ValueError("DOCX expanded size exceeds limit")
            for item in infos:
                path = PurePosixPath(item.filename)
                lower = item.filename.lower()
                if (path.is_absolute() or ".." in path.parts or "\\" in item.filename
                        or item.flag_bits & 1 or item.file_size > 8 * 1024 * 1024):
                    raise ValueError("unsafe DOCX package entry")
                if any(token in lower for token in ("vbaproject", "embeddings/", "activex/")):
                    raise ValueError("active DOCX content is forbidden")
                if item.is_dir():
                    continue
                if lower.endswith((".xml", ".rels")):
                    raw = archive.read(item)
                    # Only UTF-8 OOXML is accepted, so UTF-16 cannot hide a DTD from inspection.
                    try:
                        xml = raw.decode("utf-8-sig")
                    except UnicodeDecodeError as exc:
                        raise ValueError("DOCX XML must use UTF-8") from exc
                    if "\x00" in xml or "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
                        raise ValueError("XML declarations with entities are forbidden")
                    element = ET.fromstring(xml)
                    for node in element.iter():
                        if node.tag.rsplit("}", 1)[-1] in {"altChunk", "object", "oleObject"}:
                            raise ValueError("embedded DOCX content is forbidden")
                        if node.get("TargetMode", "").lower() == "external":
                            raise ValueError("external DOCX relationships are forbidden")
            Document(io.BytesIO(blob))
    except (zipfile.BadZipFile, ET.ParseError, KeyError, OSError) as exc:
        raise ValueError("invalid DOCX package") from exc


def _paragraphs(document):
    # Enumerating existing XML parts avoids materializing absent header/footer parts.
    for part in document.part.package.parts:
        element = getattr(part, "_element", None)
        if element is not None:
            yield from element.iter(_W + "p")


def _text(paragraph) -> str:
    return "".join(node.text or "" for node in paragraph.iter(_W + "t"))


def _fill_paragraph(paragraph, values: Mapping[str, str]) -> None:
    nodes = list(paragraph.iter(_W + "t"))
    full = "".join(node.text or "" for node in nodes)
    spans = []
    start = 0
    for node in nodes:
        end = start + len(node.text or "")
        spans.append((node, start, end))
        start = end
    # Replace right to left, keeping the placeholder's first run formatting.
    for match in reversed(list(_PLACEHOLDER.finditer(full))):
        inserted = False
        for node, start, end in spans:
            if end <= match.start() or start >= match.end():
                continue
            local_start = max(0, match.start() - start)
            local_end = min(end - start, match.end() - start)
            old = node.text or ""
            replacement = values[match.group(1)] if not inserted else ""
            node.text = old[:local_start] + replacement + old[local_end:]
            node.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            inserted = True


class FixedArtifactStore:
    def __init__(self, data_dir: str | Path, assistant_id: str, *,
                 admin_check: Callable[[Actor], bool]) -> None:
        if not isinstance(assistant_id, str) or not re.fullmatch(r"[0-9a-f]{32}", assistant_id):
            raise ValueError("invalid Assistant id")
        self.assistant_id = assistant_id
        self.admin_check = admin_check
        root = Path(data_dir) / "assistants" / assistant_id
        if root.is_symlink():
            raise ValueError("artifact storage cannot be a symlink")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = root / "fixed.sqlite3"
        initialize(self.path, _SCHEMA)

    def _admin(self, actor: Actor) -> None:
        if not self.admin_check(actor):
            raise PermissionError("administrator access required for fixed artifacts")

    @staticmethod
    def _version(row) -> ArtifactVersion:
        return ArtifactVersion(*(row[key] for key in (
            "version_id", "task_type", "kind", "version", "created_by", "created_at",
            "source", "sha256",
        )))

    def _stage(self, actor: Actor, task_type: str, kind: str, blob: bytes,
               source: str) -> ArtifactVersion:
        self._admin(actor)
        if not isinstance(task_type, str) or not _TASK.fullmatch(task_type):
            raise ValueError("invalid task type")
        if not isinstance(source, str) or not 1 <= len(source) <= 500:
            raise ValueError("source must contain 1..500 characters")
        import secrets
        version_id = secrets.token_hex(16)
        with db_connection(self.path) as db, transaction(db):
            version = db.execute(
                "SELECT COALESCE(MAX(version),0)+1 FROM artifact_versions WHERE task_type=? AND kind=?",
                (task_type, kind),
            ).fetchone()[0]
            db.execute("INSERT INTO artifact_versions VALUES(?,?,?,?,?,?,?,?,?)", (
                version_id, task_type, kind, version, actor.storage_key(), int(time.time()),
                source, hashlib.sha256(blob).hexdigest(), blob,
            ))
            row = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                             (version_id,)).fetchone()
        return self._version(row)

    def stage_rule(self, actor: Actor, task_type: str, text: str, *, source: str,
                   required_headings: tuple[str, ...] = ()) -> ArtifactVersion:
        self._admin(actor)
        if not isinstance(text, str) or not text.strip() or len(text) > 100_000:
            raise ValueError("rule must contain 1..100000 characters")
        if (not isinstance(required_headings, tuple) or len(required_headings) > 100
                or any(not isinstance(s, str) or not 1 <= len(s) <= 200
                       for s in required_headings)):
            raise ValueError("invalid required headings")
        blob = json.dumps({"text": text, "required_headings": required_headings},
                          ensure_ascii=False, sort_keys=True).encode()
        return self._stage(actor, task_type, "rule", blob, source)

    def stage_template(self, actor: Actor, task_type: str, blob: bytes, *,
                       source: str) -> ArtifactVersion:
        self._admin(actor)
        validate_docx(blob)
        return self._stage(actor, task_type, "template", blob, source)

    def list_versions(self, actor: Actor, task_type: str) -> tuple[ArtifactVersion, ...]:
        self._admin(actor)
        with db_connection(self.path) as db:
            rows = db.execute(
                "SELECT * FROM artifact_versions WHERE task_type=? ORDER BY kind,version",
                (task_type,),
            ).fetchall()
        return tuple(self._version(row) for row in rows)

    @staticmethod
    def _verified_blob(row) -> bytes:
        if row is None:
            raise KeyError("fixed artifact version not found")
        blob = bytes(row["blob"])
        if hashlib.sha256(blob).hexdigest() != row["sha256"]:
            raise RuntimeError("fixed artifact integrity check failed")
        return blob

    def activate(self, actor: Actor, task_type: str, *, rule_id: str,
                 template_id: str | None, expected_revision: int,
                 confirmed_hashes: Mapping[str, str]) -> FixedTask:
        self._admin(actor)
        if type(expected_revision) is not int or expected_revision < 0:
            raise ValueError("invalid activation revision")
        with db_connection(self.path) as db, transaction(db):
            active = db.execute("SELECT revision FROM active_tasks WHERE task_type=?",
                                (task_type,)).fetchone()
            if (active[0] if active else 0) != expected_revision:
                raise RuntimeError("fixed task revision conflict")
            expected = {rule_id} | ({template_id} if template_id else set())
            if set(confirmed_hashes) != expected:
                raise ValueError("explicit confirmation of all version hashes is required")
            for version_id, kind in ((rule_id, "rule"), (template_id, "template")):
                if version_id is None:
                    continue
                row = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                                 (version_id,)).fetchone()
                self._verified_blob(row)
                if (row["task_type"] != task_type or row["kind"] != kind
                        or confirmed_hashes[version_id] != row["sha256"]):
                    raise ValueError("activation does not match the confirmed artifact")
            db.execute(
                "INSERT INTO active_tasks VALUES(?,?,?,?,?,?) ON CONFLICT(task_type) DO UPDATE SET "
                "rule_id=excluded.rule_id,template_id=excluded.template_id,revision=excluded.revision,"
                "activated_by=excluded.activated_by,activated_at=excluded.activated_at",
                (task_type, rule_id, template_id, expected_revision + 1,
                 actor.storage_key(), int(time.time())),
            )
        return self.resolve(task_type)

    def resolve(self, task_type: str) -> FixedTask:
        """Deterministic lookup only; never searches normal long-term memory."""
        with db_connection(self.path) as db, transaction(db, immediate=False):
            active = db.execute("SELECT * FROM active_tasks WHERE task_type=?",
                                (task_type,)).fetchone()
            if active is None:
                raise KeyError("no active fixed rules for this task type")
            rule = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                              (active["rule_id"],)).fetchone()
            data = json.loads(self._verified_blob(rule))
            template = None
            placeholders = ()
            if active["template_id"]:
                row = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                                 (active["template_id"],)).fetchone()
                document = Document(io.BytesIO(self._verified_blob(row)))
                placeholders = tuple(sorted({m.group(1) for p in _paragraphs(document)
                                             for m in _PLACEHOLDER.finditer(_text(p))}))
                template = self._version(row)
        return FixedTask(self.assistant_id, task_type, active["revision"], self._version(rule),
                         template, data["text"], tuple(data["required_headings"]), placeholders)

    def render(self, task: FixedTask, values: Mapping[str, str]) -> RenderedDocument:
        """Fill a captured template version, preserving native runs, tables and geometry."""
        if task.assistant_id != self.assistant_id:
            raise PermissionError("fixed task belongs to another Assistant")
        if task.template is None:
            raise ValueError("task has no DOCX template")
        # Verify both artifacts against the captured snapshot, not mutable active pointers.
        with db_connection(self.path) as db:
            rule = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                              (task.rule.version_id,)).fetchone()
            rule_data = json.loads(self._verified_blob(rule))
            template = db.execute("SELECT * FROM artifact_versions WHERE version_id=?",
                                  (task.template.version_id,)).fetchone()
            blob = self._verified_blob(template)
        if (self._version(rule) != task.rule or self._version(template) != task.template
                or task.text != rule_data["text"]
                or task.required_headings != tuple(rule_data["required_headings"])
                or task.rule.task_type != task.task_type
                or task.template.task_type != task.task_type):
            raise ValueError("fixed task snapshot was modified")
        if (not isinstance(values, Mapping) or len(values) > 200
                or any(not isinstance(k, str) or not isinstance(v, str) or len(v) > 100_000
                       or any(ord(c) < 32 for c in v) for k, v in values.items())):
            raise ValueError("template values must be bounded, single-line text")
        document = Document(io.BytesIO(blob))
        paragraphs = list(_paragraphs(document))
        needed = {m.group(1) for p in paragraphs for m in _PLACEHOLDER.finditer(_text(p))}
        if set(values) != needed:
            raise ValueError("template placeholders and supplied values do not match")
        for paragraph in paragraphs:
            _fill_paragraph(paragraph, values)
        texts = [_text(p) for p in paragraphs]
        if any("{{" in text or "}}" in text for text in texts):
            raise ValueError("unresolved template placeholder")
        if not set(task.required_headings) <= set(texts):
            raise ValueError("document is missing a required heading")
        output = io.BytesIO()
        document.save(output)
        content = output.getvalue()
        validate_docx(content)
        return RenderedDocument(content, task, hashlib.sha256(content).hexdigest())
