"""The real turn loop against an in-process OpenAI-compatible HTTP server.

``agent/core.py`` + ``agent/client.py`` (the ``OpenAIClient`` transport, not
the ``StubClient`` shortcut) driven end-to-end: client request -> tool call ->
tool result -> final answer, plus the eval scoring layer that wraps the loop.
The model is a canned ``http.server`` bound to 127.0.0.1 on an ephemeral port
inside the test process: no network beyond localhost, no GPU, no recordings.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.client import build_client
from agent.core import run_triage_agent
from config import settings
from database import connect as db_connect
from eval.run_evals import evaluate_agent

TARGET = "45.83.220.5"
ALERT_MESSAGE = "ET SCAN Nikto survey against the web portal"
DECISION_JSON = json.dumps(
    {
        "decision": "BLOCK_IP",
        "confidence_score": 90,
        "reasoning": "Nikto scan against the portal from an external IP",
        "recommended_playbook": "Block at the edge firewall, watch for retries",
    }
)


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    """Answers POST /v1/chat/completions with the next canned response."""

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append({"path": self.path, "body": json.loads(raw)})
        try:
            payload, status = self.server.next_response(), 200
        except Exception as exc:  # surface a drained queue as a failed call
            payload, status = {"error": {"message": str(exc)}}, 500
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:  # keep pytest output clean
        pass


class _MockLLMServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.requests: list[dict] = []
        self._responses: list[dict] = []

    def queue(self, message: dict, finish_reason: str) -> None:
        self._responses.append(
            {
                "id": f"chatcmpl-mock-{len(self._responses) + 1}",
                "object": "chat.completion",
                "created": 1700000000,
                "model": settings.openai_model,
                "choices": [
                    {
                        "index": 0,
                        "message": message,
                        "logprobs": None,
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            }
        )

    def next_response(self) -> dict:
        if not self._responses:
            raise RuntimeError("mock LLM server ran out of canned responses")
        return self._responses.pop(0)


@pytest.fixture()
def mock_openai_server():
    server = _MockLLMServer(("127.0.0.1", 0), _MockOpenAIHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def alert_db(empty_db, monkeypatch):
    """A triage database holding exactly one alert for the target IP."""
    monkeypatch.setattr(settings, "triage_db_path", empty_db)  # query_triage_db reads this
    conn = db_connect(empty_db, readonly=False)
    conn.execute(
        "INSERT INTO alerts (timestamp, sensor, src_ip, dest_ip, alert_data) VALUES (?, ?, ?, ?, ?)",
        (
            "05/10-10:00:00.000001",
            "IDS-BO-EDGE",
            TARGET,
            "10.20.1.10",
            json.dumps({"timestamp": "05/10-10:00:00.000001", "message": ALERT_MESSAGE, "source_ip": TARGET}),
        ),
    )
    conn.commit()
    conn.close()
    return empty_db


def point_client_at_mock(monkeypatch, server) -> None:
    """Select the openai provider in live mode and aim it at the mock server."""
    monkeypatch.setattr(settings, "llm_mode", "live")
    monkeypatch.setattr(settings, "llm_provider", "openai")
    monkeypatch.setattr(settings, "openai_base_url", f"http://127.0.0.1:{server.server_address[1]}/v1")
    monkeypatch.setattr(settings, "openai_api_key", "test-key-not-used")
    monkeypatch.setattr(settings, "openai_model", "mock-triage-1")
    # Keep the reputation tool offline no matter what the local .env says.
    monkeypatch.setattr(settings, "abuseipdb_api_key", None)


def test_agent_turn_loop_over_openai_compatible_server(mock_openai_server, alert_db, monkeypatch):
    point_client_at_mock(monkeypatch, mock_openai_server)
    server = mock_openai_server
    # Turn 1: the model calls the DB tool. Turn 2: it emits the final verdict.
    server.queue(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call-1",
                    "type": "function",
                    "function": {
                        "name": "query_triage_db",
                        "arguments": json.dumps(
                            {"sql_query": f"SELECT * FROM alerts WHERE src_ip = '{TARGET}' ORDER BY timestamp DESC"}
                        ),
                    },
                }
            ],
        },
        finish_reason="tool_calls",
    )
    server.queue({"role": "assistant", "content": DECISION_JSON}, finish_reason="stop")

    result = run_triage_agent(TARGET, client=build_client(), alert_text=ALERT_MESSAGE)

    assert result.action.decision == "BLOCK_IP"
    assert result.action.confidence_score == 90
    assert result.turns == 2
    assert result.tool_calls == 1
    assert result.prompt_tokens == 200 and result.completion_tokens == 40

    # Plumbing round-trip, request side: both turns hit the chat completions
    # endpoint with the model, the tools schema, and OpenAI sampling defaults.
    assert [call["path"] for call in server.requests] == ["/v1/chat/completions"] * 2
    first = server.requests[0]["body"]
    assert first["model"] == "mock-triage-1"
    assert first["temperature"] == 0.1 and first["seed"] == 7
    tool_names = [tool["function"]["name"] for tool in first["tools"]]
    assert tool_names == ["check_ip_reputation", "query_triage_db"]
    assert first["tools"][1]["function"]["parameters"]["required"] == ["sql_query"]
    assert [m["role"] for m in first["messages"]] == ["system", "user"]
    assert TARGET in first["messages"][1]["content"]

    # Plumbing round-trip, response side: the tool result is fed back with the
    # tool_call id and the alert evidence the query actually returned.
    followup = server.requests[1]["body"]["messages"]
    assert followup[2]["role"] == "assistant"
    assert followup[2]["tool_calls"][0]["id"] == "call-1"
    assert followup[3] == {"role": "tool", "tool_call_id": "call-1", "content": result.tool_log[0]["result"]}
    assert "Nikto" in followup[3]["content"]


def test_eval_scoring_round_trip_over_openai_compatible_server(mock_openai_server, alert_db, monkeypatch):
    point_client_at_mock(monkeypatch, mock_openai_server)
    server = mock_openai_server
    server.queue(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call-1",
                    "type": "function",
                    "function": {
                        "name": "query_triage_db",
                        "arguments": json.dumps({"sql_query": f"SELECT * FROM alerts WHERE src_ip = '{TARGET}'"}),
                    },
                }
            ],
        },
        finish_reason="tool_calls",
    )
    server.queue({"role": "assistant", "content": DECISION_JSON}, finish_reason="stop")

    case = {
        "id": "toy-mock",
        "target_identifier": TARGET,
        "expected_decision": "BLOCK_IP",
        "expected_evidence": [{"signature": "Nikto survey"}],
    }
    row = evaluate_agent(case, alert_db, build_client())

    assert row["error"] is None
    assert row["decision"] == "BLOCK_IP"
    assert row["decision"] == case["expected_decision"]
    assert row["confidence"] == 90 and "Nikto" in row["reasoning"]
    assert row["turns"] == 2 and row["tool_calls"] == 1
    assert (row["evidence_found"], row["evidence_total"]) == (1, 1)
    assert row["tokens"] == 240
