"""Atomic local status snapshots and a loopback-only operator dashboard."""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from frontier._files import atomic_write, canonical_json, read_file, strict_json
from frontier.safety.audit import AuditTrail, GENESIS, redact_secrets, utc_now, verify_audit_log
from frontier.safety.killswitch import KillSwitch

_TERMINAL = {"COMPLETED", "KILLED", "FAILED", "QUARANTINED", "NO_VERIFIED_QUOTES"}
_STATES = _TERMINAL | {"INIT", "RUNNING"}


class LiveMonitor:
    def __init__(self, state_dir: Path, run_id: str, killswitch: KillSwitch | None = None,
                 *, observer: bool = False):
        self.path = Path(state_dir) / "status.json"
        self.killswitch = killswitch
        self._observer = observer
        self._audit: AuditTrail | None = None
        self._lock = threading.RLock()
        self._started = time.monotonic()
        now = utc_now()
        self._state = {
            "run_id": redact_secrets(run_id), "status": "INIT", "stage": "",
            "stage_index": 0, "total_stages": 5, "backend": "", "model": "",
            "cost_usd": 0.0, "max_run_cost_usd": 0.0, "total_cost_usd": 0.0,
            "max_total_cost_usd": 0.0, "tokens_used": 0, "max_run_tokens": 0,
            "started_utc": now, "updated_utc": now, "elapsed_sec": 0.0,
            "llm_calls": 0, "max_llm_calls": 0, "steps": 0, "max_steps": 0,
            "sources_scanned": 0, "sources_quarantined": 0, "guardrail_blocks": 0,
            "guardrail_findings": 0, "data_anomalies": 0,
            "kill_switch_tripped": False, "kill_reason": "", "audit_path": "",
            "audit_head_hash": GENESIS, "recent_events": [],
        }
        if not observer:
            self._write(self._state)

    @classmethod
    def observe(cls, state_dir: Path, killswitch: KillSwitch) -> "LiveMonitor":
        return cls(state_dir, "", killswitch, observer=True)

    def bind_audit(self, audit: AuditTrail) -> None:
        with self._lock:
            self._audit = audit
            self.update(audit_path=str(audit.path))

    def _audit_snapshot(self) -> tuple[bool, str, list[dict]]:
        if self._audit is None:
            return True, GENESIS, []
        try:
            verification, records = self._audit.read_verified()
            return verification.ok, verification.head_hash, records[-30:]
        except (OSError, RuntimeError, ValueError):
            return False, GENESIS, []

    def _write(self, state: dict) -> None:
        atomic_write(self.path, canonical_json(state) + b"\n")

    def update(self, **changes) -> dict:
        if changes.keys() - self._state.keys():
            raise ValueError("Unknown monitor status field")
        with self._lock:
            status = changes.get("status", self._state["status"])
            if status not in _STATES:
                raise ValueError("Invalid run status")
            if self._state["status"] in _TERMINAL and status != self._state["status"]:
                raise ValueError("Terminal run status cannot be changed")
            state = {**self._state, **redact_secrets(changes), "updated_utc": utc_now()}
            if self._state["status"] not in _TERMINAL:
                state["elapsed_sec"] = round(time.monotonic() - self._started, 3)
            if self._audit is not None:
                _, head, events = self._audit_snapshot()
                state.update(audit_head_hash=head, recent_events=events)
            self._write(state)
            self._state = state
            return self.snapshot()

    def snapshot(self, *, verify: bool = False) -> dict:
        with self._lock:
            state = dict(self._state)
            if self._observer:
                try:
                    with read_file(self.path) as source:
                        state.update(strict_json(source.read(1024 * 1024)))
                except FileNotFoundError:
                    pass
                if verify:
                    state["audit_integrity"] = "NO RUN"
                    if state["audit_path"]:
                        result = verify_audit_log(Path(state["audit_path"]))
                        state["audit_integrity"] = "CHAIN VERIFIED" if result.ok else "TAMPERED"
                        state["audit_head_hash"] = result.head_hash
                state["kill_switch_tripped"], state["kill_reason"] = self.killswitch.tripwire_status()
                return redact_secrets(state)
            if state["status"] not in _TERMINAL:
                state["elapsed_sec"] = round(time.monotonic() - self._started, 3)
            if self.killswitch is not None and state["status"] != "KILLED":
                state["kill_switch_tripped"] = self.killswitch.is_tripped()
                state["kill_reason"] = self.killswitch.reason
            if verify:
                ok, head, events = self._audit_snapshot()
                state.update(audit_integrity="CHAIN VERIFIED" if ok else "TAMPERED",
                             audit_head_hash=head, recent_events=events)
            return redact_secrets(state)

    def update_budget(self, snapshot: dict) -> None:
        fields = ("total_cost_usd", "max_run_cost_usd", "max_total_cost_usd", "tokens_used",
                  "max_run_tokens", "llm_calls", "max_llm_calls")
        self.update(cost_usd=snapshot["run_cost_usd"],
                    **{field: snapshot[field] for field in fields})


_DASHBOARD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>The Frontier · Live Run</title>
<style>
:root{color-scheme:dark;--bg:#101418;--panel:#181e25;--edge:#2e3942;--text:#eff3f5;
--muted:#a8b6c2;--accent:#a0e3d6;--danger:#ffadb1}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:16px system-ui,sans-serif}main{max-width:1040px;margin:auto;padding:40px 22px}
header,.line,.controls{display:flex;align-items:center;justify-content:space-between;gap:12px;
flex-wrap:wrap}h1{font-size:clamp(2rem,5vw,3.4rem);line-height:1;margin:0 0 10px;
font-family:Georgia,serif;font-weight:400}h2{font-size:1.04rem;margin:0 0 14px}
p,ol{margin:0}.muted{color:var(--muted)}article{background:var(--panel);border:1px solid var(--edge);
border-radius:12px;padding:20px;margin-top:16px}.grid{display:grid;
grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}.grid article{margin-top:0}
.badge{border:1px solid currentColor;border-radius:999px;padding:6px 10px;font-size:.8rem;
font-weight:700;color:var(--accent)}.danger{color:var(--danger)}progress,meter{width:100%;
height:16px;accent-color:var(--accent);margin:10px 0}.stages{display:grid;
grid-template-columns:repeat(5,1fr);gap:4px;font-size:.78rem;color:var(--muted);list-style:none;padding:0}
.stages [aria-current]{color:var(--accent);font-weight:700}.gauge{margin:0 0 12px}
button{cursor:pointer;padding:10px 14px;border-radius:7px;border:1px solid var(--edge);
background:#232d37;color:var(--text);font:inherit}button:focus-visible{outline:2px solid var(--accent)}
#kill{background:#a52336;border-color:#dc5364;color:white;font-weight:700}
ul.feed{list-style:none;padding:0;margin:0;max-height:18rem;overflow:auto}
li.event{border-top:1px solid var(--edge);padding:8px 0;overflow-wrap:anywhere}
#killReason,#connection{margin-top:10px}
</style></head><body><main>
<header><div><h1>The Frontier</h1><p id="identity" class="muted">Loading live run…</p></div>
<div class="line"><span id="status" class="badge" aria-live="polite">INIT</span>
<span id="chain" class="badge" aria-live="polite">Checking audit</span></div></header>
<article><div class="line"><h2>Editorial progress</h2><span id="counters" class="muted"></span></div>
<progress id="progress" max="5" value="0" aria-label="Editorial progress"></progress>
<ol class="stages"><li>Inquiry</li><li>Evidence</li><li>Red team</li><li>Draft</li><li>Delivery</li></ol>
</article>
<article><h2>Run budget</h2>
<div class="grid">
<div class="gauge"><div class="line"><label for="runCost">Run USD</label><span id="runCostText"></span></div>
<meter id="runCost" min="0" max="1" value="0"></meter></div>
<div class="gauge"><div class="line"><label for="totalCost">Total USD</label><span id="totalCostText"></span></div>
<meter id="totalCost" min="0" max="1" value="0"></meter></div>
<div class="gauge"><div class="line"><label for="tokens">Run tokens</label><span id="tokensText"></span></div>
<meter id="tokens" min="0" max="1" value="0"></meter></div>
</div></article>
<article><div class="controls"><div><h2>Emergency controls</h2><p id="killReason" class="muted"></p></div>
<div><button id="kill">Emergency Kill Switch</button> <button id="clear">Clear tripwire</button></div></div>
<p id="connection" role="status" class="muted"></p></article>
<div class="grid" style="margin-top:16px">
<article><h2>Guardrail blocks <span id="blockCount" class="muted"></span></h2><ul id="blocks" class="feed"></ul></article>
<article><h2>Recent audit events</h2><ul id="events" class="feed"></ul></article>
</div></main>
<script>
const el = id => document.getElementById(id);
const money = n => '$' + n.toFixed(4);
const count = n => n.toLocaleString();
function gauge(id, value, limit, format) {
  const meter = el(id);
  meter.max = Math.max(limit, 1e-9); meter.value = Math.min(value, meter.max);
  el(id + 'Text').textContent = format(value) + ' / ' + format(limit);
}
function feed(id, events, empty) {
  const entries = [...events].reverse().map(e => {
    const li = document.createElement('li'); li.className = 'event';
    const detail = e.data && (e.data.reason ||
      [...(e.data.guardrail_findings || []), ...(e.data.data_anomalies || [])].join(', '));
    li.textContent = [e.stage, e.event.replaceAll('_', ' '), detail].filter(Boolean).join(' · ');
    return li;
  });
  if (!entries.length) {
    const li = document.createElement('li'); li.className = 'muted'; li.textContent = empty;
    entries.push(li);
  }
  el(id).replaceChildren(...entries);
}
async function refresh() {
  try {
    const response = await fetch('/api/status', {cache:'no-store'});
    if (!response.ok) throw Error('Status unavailable');
    const s = await response.json();
    el('identity').textContent = [s.run_id,s.backend,s.model].filter(Boolean).join(' · ');
    el('status').textContent = s.status;
    el('status').classList.toggle('danger', ['KILLED','FAILED','QUARANTINED','NO_VERIFIED_QUOTES'].includes(s.status));
    el('chain').textContent = s.audit_integrity;
    el('chain').classList.toggle('danger', s.audit_integrity === 'TAMPERED');
    el('progress').value = s.stage_index;
    document.querySelectorAll('.stages li').forEach((li, i) => {
      if (i + 1 === s.stage_index) li.setAttribute('aria-current','step');
      else li.removeAttribute('aria-current');
    });
    el('counters').textContent = s.llm_calls + '/' + s.max_llm_calls + ' calls · ' +
      s.steps + '/' + s.max_steps + ' steps';
    gauge('runCost',s.cost_usd,s.max_run_cost_usd,money);
    gauge('totalCost',s.total_cost_usd,s.max_total_cost_usd,money);
    gauge('tokens',s.tokens_used,s.max_run_tokens,count);
    el('killReason').textContent = s.kill_switch_tripped ? s.kill_reason : 'Tripwire clear';
    el('blockCount').textContent = count(s.guardrail_blocks);
    feed('blocks',s.recent_events.filter(e => e.event === 'guardrail_block' ||
      (e.event === 'source_inspected' && e.data.status === 'QUARANTINED')),'No blocks');
    feed('events',s.recent_events,'No events');
    el('connection').textContent = '';
  } catch { el('connection').textContent = 'Waiting for the local status server'; }
}
async function control(action) {
  try {
    const response = await fetch('/api/' + action, {method:'POST'});
    if (!response.ok) throw Error('Operator action failed');
    await refresh();
  } catch { el('connection').textContent = 'Operator action failed'; }
}
el('kill').onclick = () => control('kill');
el('clear').onclick = () => control('clear');
async function poll() { await refresh(); setTimeout(poll,1000); }
poll();
</script></body></html>"""


class MonitorServer:
    def __init__(self, monitor: LiveMonitor, port: int = 0):
        self.monitor = monitor
        self._server = ThreadingHTTPServer(("127.0.0.1", port), self._handler())
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}"

    def _handler(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                self.request.settimeout(2)
                super().setup()

            def log_message(self, *_):
                pass

            def _send(self, status, body, content_type="application/json; charset=utf-8"):
                if isinstance(body, dict):
                    body = canonical_json(body)
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; script-src 'unsafe-inline'; "
                                 "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
                try:
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    # The operator action already ran. A disconnect only drops the reply.
                    pass

            def _trusted_host(self):
                return self.headers.get_all("Host") == [f"127.0.0.1:{owner._server.server_port}"]

            def do_GET(self):
                if not self._trusted_host():
                    self._send(403, {"error": "Invalid monitor host"})
                    return
                if self.path == "/":
                    self._send(200, _DASHBOARD.encode("utf-8"), "text/html; charset=utf-8")
                elif self.path == "/api/status":
                    self._send(200, owner.monitor.snapshot(verify=True))
                elif self.path == "/api/events":
                    status = owner.monitor.snapshot(verify=True)
                    self._send(200, {"events": status["recent_events"],
                                     "audit_integrity": status["audit_integrity"],
                                     "audit_head_hash": status["audit_head_hash"]})
                else:
                    self._send(404, {"error": "Unknown route"})

            def do_POST(self):
                origin = self.headers.get("Origin")
                fetch_site = self.headers.get("Sec-Fetch-Site")
                if (not self._trusted_host() or origin not in {None, owner.url}
                        or fetch_site not in {None, "none", "same-origin"}):
                    self._send(403, {"error": "Cross-origin operator action denied"})
                    return
                if self.path not in {"/api/kill", "/api/clear"}:
                    self._send(404, {"error": "Unknown route"})
                    return
                kill = owner.monitor.killswitch
                if kill is None:
                    self._send(409, {"error": "Kill switch is unavailable"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 <= length <= 2048 or self.headers.get("Transfer-Encoding") is not None:
                        raise ValueError
                    data = {}
                    if length:
                        if self.headers.get_content_type() != "application/json":
                            raise ValueError
                        data = strict_json(self.rfile.read(length))
                    if not isinstance(data, dict) or not isinstance(data.get("reason", ""), str):
                        raise ValueError
                except (ValueError, OSError, RecursionError):
                    self._send(400, {"error": "Invalid operator request"})
                    return
                try:
                    if self.path == "/api/kill":
                        kill.trip(data.get("reason", "Dashboard emergency stop"), "http")
                    else:
                        kill.clear()
                    self._send(200, owner.monitor.snapshot(verify=True))
                except (OSError, RuntimeError, ValueError):
                    self._send(409, {"error": "Operator action could not be persisted"})

        return Handler

    def start(self):
        if self._thread is not None:
            raise RuntimeError("Monitor server already started")
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def close(self):
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join()
            self._thread = None
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.close()
