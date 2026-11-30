"""Console page regressions: served, self-contained, no unsafe DOM sinks, wired to real APIs."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mimi.admin import ConsoleAuth, create_admin_app
from mimi.assistant.repository import AssistantRepository
from mimi.audit.trail import AuditTrail
from mimi.tools.approvals import ApprovalStore

CONSOLE = Path(__file__).resolve().parents[1] / "src" / "mimi" / "admin" / "console.html"

REQUIRED_API_PATHS = (
    "/api/status",
    "/api/setup",
    "/api/login",
    "/api/logout",
    "/api/password",
    "/api/assistants",
    "/api/bindings",
    "/api/bindings/state",
    "/api/owners",
    "/api/global-owners",
    "/api/policies/group",
    "/api/policies/personal",
    "/api/network",
    "/api/approvals",
    "/api/memory/",
    "/api/sessions/",
    "/api/memory/' + enc(id) + '/export",
    "/api/rules/",
    "/api/audit/",
    "/api/audit/retention",
    "/api/audit/prune",
    "/api/quota/",
    "/api/migrations/botconfig/preview",
)


@pytest.fixture
def client(tmp_path):
    app = create_admin_app(
        repository=AssistantRepository(tmp_path / "registry.sqlite3"),
        audit=AuditTrail(tmp_path),
        approvals=ApprovalStore(tmp_path / "approvals.sqlite3"),
        auth=ConsoleAuth(tmp_path / "console.sqlite3"),
        data_dir=str(tmp_path),
    )
    with TestClient(app) as console:
        yield console


def test_console_page_is_served_with_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert "管理控制台" in response.text
    assert client.get("/api/assistants").status_code == 401


def test_console_is_self_contained_and_uses_no_unsafe_dom_sinks():
    html = CONSOLE.read_text(encoding="utf-8")
    assert "innerHTML" not in html
    assert "outerHTML" not in html
    assert "document.write" not in html
    assert "eval(" not in html
    # No remote scripts, styles, fonts or images: the console must work offline on loopback.
    for match in re.findall(r'(?:src|href)="([^"]*)"', html):
        assert match.startswith("#") or match.startswith("/"), match
    assert "http://" not in html
    assert "https://" not in html
    assert re.search(r"<script>", html) and "</script>" in html


def test_console_references_only_implemented_endpoints():
    html = CONSOLE.read_text(encoding="utf-8")
    for path in REQUIRED_API_PATHS:
        assert path in html, path
    # The policies endpoints are fetched with query strings, never with a GET body.
    assert "'/api/policies/group' + query(target)" in html
    assert "'/api/policies/personal' + query(actor)" in html
    assert "method:'GET',body" not in html


def test_console_element_ids_are_unique_and_every_lookup_exists():
    html = CONSOLE.read_text(encoding="utf-8")
    ids = re.findall(r'\bid="([A-Za-z0-9_-]+)"', html)
    assert len(ids) == len(set(ids))
    script = re.search(r"<script>(.*)</script>", html, re.S)
    assert script is not None
    looked_up = set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", script.group(1)))
    assert looked_up - set(ids) == set()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is unavailable for a syntax check")
def test_console_inline_script_parses():
    html = CONSOLE.read_text(encoding="utf-8")
    script = re.search(r"<script>(.*)</script>", html, re.S)
    assert script is not None
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "console.js"
        path.write_text(script.group(1), encoding="utf-8")
        result = subprocess.run(
            ["node", "--check", str(path)], capture_output=True, text=True, timeout=60,
        )
    assert result.returncode == 0, result.stderr[-2000:]


def test_console_never_ships_a_default_or_echoed_credential():
    html = CONSOLE.read_text(encoding="utf-8")
    for forbidden in ("admin123", "password123", "default password", "changeme"):
        assert forbidden not in html.lower()
    # Tokens stay in page memory: no cookies, localStorage or sessionStorage persistence.
    for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
        assert forbidden not in html


def test_console_confirms_permission_expansion_with_a_dialog_before_replay():
    html = CONSOLE.read_text(encoding="utf-8")
    assert "$('confirmationDialog').showModal()" in html
    assert "permission_expansion_requires_confirmation" in html
    # The original payload is frozen and only challenge_id is added on replay.
    assert "Object.freeze" in html or "const snapshot = JSON.stringify(payload)" in html
    assert "...JSON.parse(snapshot),challenge_id:error.data.challenge_id" in html


def _script_source() -> str:
    html = CONSOLE.read_text(encoding="utf-8")
    match = re.search(r"<script>(.*)</script>", html, re.S)
    assert match is not None
    return match.group(1)


def _function_source(script: str, name: str) -> str:
    """Extract one top-level function by balanced braces so the test tracks real code."""
    match = re.search(rf"(?:async )?function {re.escape(name)}\([^)]*\) \{{", script)
    assert match is not None, name
    depth = 0
    for index in range(match.end() - 1, len(script)):
        if script[index] == "{":
            depth += 1
        elif script[index] == "}":
            depth -= 1
            if depth == 0:
                return script[match.start():index + 1]
    raise AssertionError(f"unbalanced function body: {name}")


@pytest.mark.skipif(shutil.which("node") is None, reason="node is unavailable for a behavior check")
def test_global_owner_buttons_reach_the_put_endpoint():
    """The loader must hand its payload to the mutation step; a missing return broke both buttons."""
    script = _script_source()
    functions = "\n".join(_function_source(script, name) for name in (
        "globalOwnerActor", "loadGlobalOwners", "changeGlobalOwner"))
    harness = "\n".join([
        "const calls = []; const confirmations = [];",
        "const values = { globalOwnerChannel: 'onebot', globalOwnerActor: 'owner' };",
        "const state = { token: 'token', epoch: 0 };",
        "function $(id) { return { value: values[id] }; }",
        "function requiredText(id) { return $(id).value; }",
        "function table(id, columns, rows) { calls.push(['table', id, rows.length]); }",
        "function listData(value, key) {",
        "  const rows = Array.isArray(value) ? value : value && value[key];",
        "  if (!Array.isArray(rows)) throw new Error('服务端列表格式不符合约定。'); return rows;",
        "}",
        "const server = { actors: [{ channel: 'onebot', actor_id: 'owner' }], revision: 1 };",
        "function api(path, options) { calls.push([(options && options.method) || 'GET', path]);",
        "  return Promise.resolve(server); }",
        "async function mutate(path, method, payload) {",
        "  calls.push(['mutate', method, path, JSON.stringify(payload)]); return server; }",
        "async function mustConfirm(title, explanation, details) {",
        "  confirmations.push(details); if (process.env.HARNESS_CANCEL) throw new Error('cancelled'); }",
        "function status(value) { calls.push(['status', value]); }",
        functions,
        "(async () => {",
        "  await changeGlobalOwner(true);",
        "  try { await changeGlobalOwner(false); }",
        "  catch (error) { if (!process.env.HARNESS_CANCEL) throw error; }",
        "  console.log(JSON.stringify({ calls, confirmations }));",
        "})().catch(error => {",
        "  console.log(JSON.stringify({ error: String(error && error.message), calls }));",
        "  process.exitCode = 3;",
        "});",
    ])
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "global-owners.js"
        path.write_text(harness, encoding="utf-8")
        # The cancel run deliberately narrows PATH; resolve node first so a
        # runner-installed node outside /usr/bin still executes.
        node = shutil.which("node") or "node"
        add = subprocess.run([node, str(path)], capture_output=True, text=True, timeout=60)
        cancel = subprocess.run([node, str(path)], capture_output=True, text=True, timeout=60,
                                env={"PATH": "/usr/bin:/bin", "HARNESS_CANCEL": "1"})
    assert add.returncode == 0, add.stderr[-2000:]
    result = json.loads(add.stdout)
    assert "error" not in result, result
    puts = [call for call in result["calls"] if call[0] == "mutate"]
    assert [call[1:3] for call in puts] == [["PUT", "/api/global-owners"]] * 2
    assert json.loads(puts[0][3]) == {
        "actor": {"channel": "onebot", "actor_id": "owner"}, "enabled": True}
    assert json.loads(puts[1][3])["enabled"] is False
    # Removing a global owner is an immediate privilege reduction and needs confirmation.
    assert len(result["confirmations"]) == 1
    assert result["confirmations"][0]["actor"] == {"channel": "onebot", "actor_id": "owner"}
    assert [call[1] for call in result["calls"] if call[0] == "table"] == [
        "globalOwnerList", "globalOwnerList", "globalOwnerList", "globalOwnerList"]
    # Cancelling the confirmation must not send the removal.
    assert cancel.returncode == 0, cancel.stderr[-2000:]
    cancelled = json.loads(cancel.stdout)
    assert [call[1:3] for call in cancelled["calls"] if call[0] == "mutate"] == [
        ["PUT", "/api/global-owners"]]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is unavailable for a behavior check")
def test_binding_editor_submits_monotonic_unbound_revision(tmp_path):
    script = _script_source()
    submit = re.search(r"onSubmit\('bindingForm',async \(\) => \{.*?\n  \}\);", script, re.S)
    assert submit is not None
    harness = "\n".join([
        "const state = {}; const elements = {}; let save; const calls = [];",
        "function $(id) { return elements[id] ||= {}; }",
        "function principal() { return {channel:'onebot',bot_id:'bot1',scope:'group',peer_id:'g1'}; }",
        "function query(p) { return '?' + new URLSearchParams(p); }",
        "function identityKey(p) { return JSON.stringify(p); }",
        "function assistantId() { return 'target'; }",
        "async function api(path) { calls.push(path); return {assistant_id:null,revision:2}; }",
        "async function mutate(path,method,payload) { calls.push({path,method,payload}); }",
        "async function refreshBindings() {} function status() {}",
        "function onSubmit(id,callback) { save = callback; }",
        _function_source(script, "loadBinding"),
        submit.group(0),
        "(async () => { await loadBinding(); await save();",
        " console.log(JSON.stringify({calls,state,disabled:$('saveBinding').disabled}));",
        "})().catch(error => { console.error(error); process.exitCode = 1; });",
    ])
    path = tmp_path / "binding.js"
    path.write_text(harness, encoding="utf-8")
    result = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["state"]["binding"]["revision"] == 2 and data["disabled"] is False
    mutation = next(item for item in data["calls"] if isinstance(item, dict))
    assert mutation["method"] == "PUT" and mutation["payload"]["expected_revision"] == 2
    assert all(path.startswith("/api/bindings/state?") for path in data["calls"]
               if isinstance(path, str))


def test_new_assistant_defaults_inherit_rather_than_baking_in_runtime_limits():
    """A child must submit null limits; hardcoded defaults silently overrode the parent."""
    html = CONSOLE.read_text(encoding="utf-8")
    match = re.search(r"const defaultConfig = \{(.*?)\};", html, re.S)
    assert match is not None
    body = match.group(1)
    for key in ("system_prompt", "tools", "readable_roots", "max_runtime_seconds",
                "max_memory_mb", "max_concurrent", "daily_calls", "sandbox_mode"):
        assert re.search(rf"{key}: null", body), key
    # writable_roots stays an explicit empty list: it is never inherited.
    assert "writable_roots: []" in body


def test_assistant_form_and_json_stay_in_sync_both_ways():
    html = CONSOLE.read_text(encoding="utf-8")
    script = _script_source()
    # The structured form is an editing layer; the JSON textarea remains authoritative.
    for name in ("formFromConfig", "configFromForm", "syncFormToJson", "syncJsonToForm"):
        assert f"function {name}(" in script, name
    assert "syncFormToJson();\n    const selected = state.selectedAssistant;" in script
    # Unknown keys must survive a form edit instead of being dropped.
    assert "const result = {...base};" in script
    # Inherited limits must serialize to null, never NaN from an empty input.
    assert "$('cfgLimitsInherit').checked || raw === '' ? null : Number(raw)" in script
    for element_id in ("cfgPromptInherit", "cfgToolsInherit", "cfgRootsInherit", "cfgLimitsInherit"):
        assert f'id="{element_id}"' in html, element_id


@pytest.mark.skipif(shutil.which("node") is None, reason="node is unavailable for a behavior check")
def test_config_from_form_emits_null_for_inherited_fields(tmp_path):
    """Exercise the real serializer: inherited fields null, picked tools deduplicated."""
    script = _script_source()
    harness = "\n".join([
        "const values = {assistantConfig:'{\"future_field\":{\"a\":1}}', cfgParent:'parent1',",
        "  cfgPrompt:'hello', cfgToolsExtra:'custom, custom ,other', cfgRoots:'/a\\n/b\\n', cfgSandbox:'read-only',",
        "  cfgRuntime:'', cfgMemory:'256', cfgConcurrent:'', cfgDaily:''};",
        "const checked = {cfgPromptInherit:false, cfgToolsInherit:false, cfgRootsInherit:false,",
        "  cfgLimitsInherit:false, 'cfgTool-shell':true, 'cfgTool-render_docx':true};",
        "function $(id) { return {value: values[id] ?? '', checked: !!checked[id]}; }",
        "const json = v => JSON.stringify(v, null, 2);",
        "const knownTools = [['shell',''],['http_get',''],['file_read',''],['memory_propose',''],",
        "  ['memory_export',''],['memory_forget',''],['render_docx','']];",
        "const numericFields = [['cfgRuntime','max_runtime_seconds'],['cfgMemory','max_memory_mb'],",
        "  ['cfgConcurrent','max_concurrent'],['cfgDaily','daily_calls']];",
        _function_source(script, "configFromForm"),
        "const out = configFromForm();",
        "checked.cfgLimitsInherit = true; checked.cfgToolsInherit = true;",
        "const inherited = configFromForm();",
        "console.log(JSON.stringify({out, inherited}));",
    ])
    path = tmp_path / "config-form.js"
    path.write_text(harness, encoding="utf-8")
    result = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr[-2000:]
    data = json.loads(result.stdout)
    out = data["out"]
    assert out["parent_id"] == "parent1" and out["system_prompt"] == "hello"
    assert out["tools"] == ["shell", "render_docx", "custom", "other"]
    assert out["readable_roots"] == ["/a", "/b"]
    assert out["max_memory_mb"] == 256 and out["max_runtime_seconds"] is None
    assert out["future_field"] == {"a": 1}, "unknown keys must be preserved"
    assert out["writable_roots"] == []
    inherited = data["inherited"]
    assert inherited["tools"] is None
    for key in ("max_runtime_seconds", "max_memory_mb", "max_concurrent", "daily_calls"):
        assert inherited[key] is None, key


def test_active_nav_state_outranks_the_generic_button_hover_rule():
    """White-on-light nav text was unreadable because hover overrode the active tab."""
    html = CONSOLE.read_text(encoding="utf-8")
    assert "nav button:hover:not(:disabled):not([aria-current=page])" in html
    assert "nav button[aria-current=page]:hover:not(:disabled)" in html
