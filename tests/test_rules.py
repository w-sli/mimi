"""Fixed artifacts never share the mutable conversational memory database."""

import io
import sqlite3
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
from docx import Document
from docx.shared import Pt

from mimi.models.identity import Actor
from mimi.rules import FixedArtifactStore, validate_docx
from mimi.storage.sqlite import db_connection

ADMIN = Actor("onebot", "admin")
USER = Actor("onebot", "user")


def template_bytes():
    doc = Document()
    doc.add_heading("Report", level=1)
    p = doc.add_paragraph("Title: ")
    p.add_run("{{ti").bold = True
    p.add_run("tle}}")
    p.add_run("; {{title}}.").italic = True
    doc.add_table(1, 1).cell(0, 0).text = "{{body}}"
    doc.sections[0].header.paragraphs[0].text = "For {{recipient}}"
    doc.styles["Normal"].font.size = Pt(11)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def store_at(tmp_path, assistant="a" * 32):
    return FixedArtifactStore(tmp_path, assistant, admin_check=lambda actor: actor == ADMIN)


def publish(store):
    rule = store.stage_rule(ADMIN, "report", "Use the fixed report format.", source="admin",
                            required_headings=("Report",))
    template = store.stage_template(ADMIN, "report", template_bytes(), source="upload")
    task = store.activate(ADMIN, "report", rule_id=rule.version_id,
                          template_id=template.version_id, expected_revision=0,
                          confirmed_hashes={rule.version_id: rule.sha256,
                                            template.version_id: template.sha256})
    return task


def test_explicit_activation_immutable_versions_and_authorization(tmp_path):
    store = store_at(tmp_path)
    with pytest.raises(PermissionError):
        store.stage_rule(USER, "report", "override", source="chat")
    staged = store.stage_rule(ADMIN, "report", "first", source="manual")
    with pytest.raises(KeyError):
        store.resolve("report")
    with pytest.raises(ValueError, match="confirmation"):
        store.activate(ADMIN, "report", rule_id=staged.version_id, template_id=None,
                       expected_revision=0, confirmed_hashes={})
    first = store.activate(ADMIN, "report", rule_id=staged.version_id, template_id=None,
                           expected_revision=0, confirmed_hashes={staged.version_id: staged.sha256})
    second = store.stage_rule(ADMIN, "report", "second", source="manual")
    assert second.version == 2
    assert store.resolve("report") == first
    with db_connection(store.path) as db:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("UPDATE artifact_versions SET blob=? WHERE version_id=?",
                       (b"bad", staged.version_id))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            db.execute("DELETE FROM artifact_versions WHERE version_id=?", (staged.version_id,))
    with pytest.raises(RuntimeError, match="revision"):
        store.activate(ADMIN, "report", rule_id=second.version_id, template_id=None,
                       expected_revision=0, confirmed_hashes={second.version_id: second.sha256})
    other = store_at(tmp_path, "b" * 32)
    with pytest.raises(KeyError):
        other.resolve("report")


def test_render_split_run_placeholders_tables_headers_and_styles(tmp_path):
    store = store_at(tmp_path)
    task = publish(store)
    output = store.render(task, {"title": "Quarter one", "body": "Verified text", "recipient": "Team"})
    doc = Document(io.BytesIO(output.content))
    assert doc.paragraphs[1].text == "Title: Quarter one; Quarter one."
    assert doc.paragraphs[1].runs[1].bold is True
    assert doc.tables[0].cell(0, 0).text == "Verified text"
    assert doc.sections[0].header.paragraphs[0].text == "For Team"
    assert doc.styles["Normal"].font.size.pt == 11
    assert output.task == task and len(output.sha256) == 64
    with zipfile.ZipFile(io.BytesIO(template_bytes())) as original:
        with zipfile.ZipFile(io.BytesIO(output.content)) as rendered:
            assert original.read("word/styles.xml") == rendered.read("word/styles.xml")
    with pytest.raises(ValueError, match="placeholders"):
        store.render(task, {"title": "incomplete"})
    with pytest.raises(ValueError, match="snapshot"):
        store.render(replace(task, text="tampered"), {})
    with pytest.raises(PermissionError):
        store_at(tmp_path, "b" * 32).render(task, {})


def test_missing_required_structure_is_not_reported_as_success(tmp_path):
    store = store_at(tmp_path)
    task = publish(store)
    wrong_rule = store.stage_rule(ADMIN, "report", "Require findings", source="admin",
                                  required_headings=("Findings",))
    active = store.activate(ADMIN, "report", rule_id=wrong_rule.version_id,
                            template_id=task.template.version_id, expected_revision=1,
                            confirmed_hashes={wrong_rule.version_id: wrong_rule.sha256,
                                              task.template.version_id: task.template.sha256})
    with pytest.raises(ValueError, match="heading"):
        store.render(active, {"title": "T", "body": "B", "recipient": "R"})
    # Already-captured, immutable versions remain usable after a new version is activated.
    assert store.render(task, {"title": "T", "body": "B", "recipient": "R"}).task == task


def modified_zip(path, payload):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(template_bytes())) as src:
        with zipfile.ZipFile(out, "w") as dst:
            for item in src.infolist():
                dst.writestr(item.filename, src.read(item))
            dst.writestr(path, payload)
    return out.getvalue()


@pytest.mark.parametrize("name, content", [
    ("../escape.xml", b"<x/>"),
    ("word/vbaProject.bin", b"macro"),
    ("word/embeddings/a.bin", b"object"),
    ("word/_rels/extra.xml.rels", b'<Relationships><Relationship TargetMode="External" '
                                   b'Target="http://127.0.0.1/"/></Relationships>'),
    ("word/extra.xml", b'<!DOCTYPE x [<!ENTITY x "secret">]><x>&x;</x>'),
    ("word/extra.xml", b'<x>broken'),
])
def test_unsafe_docx_rejected(tmp_path, name, content):
    store = store_at(tmp_path)
    with pytest.raises(ValueError):
        store.stage_template(ADMIN, "report", modified_zip(name, content), source="upload")
    assert store.list_versions(ADMIN, "report") == ()


def test_invalid_and_oversized_docx_rejected():
    for blob in (b"not a zip", b"x" * (8 * 1024 * 1024 + 1)):
        with pytest.raises(ValueError):
            validate_docx(blob)


def test_version_allocation_and_activation_are_atomic(tmp_path):
    store = store_at(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        versions = list(pool.map(lambda i: store.stage_rule(
            ADMIN, "report", f"version {i}", source="manual"), range(8)))
    assert sorted(v.version for v in versions) == list(range(1, 9))
    def activate(v):
        try:
            store.activate(ADMIN, "report", rule_id=v.version_id, template_id=None,
                           expected_revision=0, confirmed_hashes={v.version_id: v.sha256})
            return True
        except RuntimeError:
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(activate, versions)) == 1
