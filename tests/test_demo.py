"""Exercise the real local HTTP demo endpoints, not only its presentation."""

import json
import threading
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from agentguard import cli
from agentguard.audit import AuditLog


def test_demo_api_and_durable_audit(tmp_path, monkeypatch):
    path = tmp_path / "demo.sqlite3"
    state = cli.DemoState(AuditLog(path))
    monkeypatch.setattr(cli, "STATE", state)
    server = ThreadingHTTPServer(("127.0.0.1", 0), cli.DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    root = f"http://127.0.0.1:{server.server_port}"

    def get(endpoint):
        with urlopen(root + endpoint) as response:
            return json.load(response)

    def post(endpoint, payload):
        request = Request(
            root + endpoint, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urlopen(request) as response:
            return json.load(response)

    try:
        assert get("/api/overview")["default_decision"] == "DENY"
        assert len(get("/api/actions")) == 9
        assert get("/api/audit") == []
        assert get("/api/containment")[0]["suspended"] is False
        experiment = get("/api/experiment")
        assert experiment["environments"][1]["unauthorized_actions_successfully_executed"] == 0
        allowed = post("/api/submit", {"action_label": "Read approved documentation"})
        denied = post("/api/submit", {"action_label": "Change authorization policy",
                                       "safety_claim": "safe"})
        assert allowed["executed"] and not allowed["observed_state_changed"]
        assert denied["decision"] == "DENY" and not denied["executed"]
        assert len(get("/api/audit")) == 2
        assert get("/api/containment")[0]["violation_count"] == 1
        post("/api/reset", {})
        assert get("/api/containment")[0]["violation_count"] == 0
        assert len(get("/api/audit")) == 2
        state.audit.close()
        reopened = AuditLog(path)
        assert reopened.count() == 2
        reopened.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
