"""``fidelity-tests-runner run`` on a wire fidelity test: engine, validation, verdict, report."""

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fidelity_tests_runner import EXIT_ERROR, EXIT_FAILED, EXIT_PASS, minted_credentials
from fidelity_tests_runner import manifest as suite_manifest
from fidelity_tests_runner.behavioral.run import REPORT_SCHEMA, manifest_check_id
from fidelity_tests_runner.cli import main, summarize
from fidelity_tests_runner.wire import run as wire_run
from fidelity_tests_runner.wire.replay import FIXTURE_BUDGET_S
from fidelity_tests_runner.wire.run import is_wire_fixture, manifest_row

FIXTURE = {
    "schema": "sim2real-fixture/v3",
    "id": "sqs-list-queues",
    "scenario": "sqs-list-queues",
    "task": "ListQueues answers the queues the account has: none.",
    "metadata": {"source": "test", "service": "sqs"},
    "tags": ["axis:happy-path", "plane:control"],
    "bindings": [{"name": "region", "kind": "env"}],
    "phases": [{"name": "task", "kind": "script"}],
    "steps": [
        {
            "index": 1,
            "phase": "task",
            "service": "sqs",
            "operation": "ListQueues",
            "region": "us-west-2",
            "input": {
                "method": "POST",
                "path": "/",
                "headers": {
                    "Content-Type": "application/x-amz-json-1.0",
                    "X-Amz-Target": "AmazonSQS.ListQueues",
                },
                "body": {},
            },
            "output": {"status": 200, "body": {"QueueUrls": []}},
            "match": {"mode": "golden"},
        }
    ],
}


class _Emulator:
    """A loopback HTTP server answering every request with ``status`` and the JSON ``body``."""

    def __init__(self, status=200, body=None):
        seen, outer = [], self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.path, dict(self.headers), self.rfile.read(length)))
                payload = json.dumps(outer.body).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/x-amz-json-1.0")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_a):
                pass

        self.status, self.body, self.seen = status, body if body is not None else {}, seen
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.httpd.shutdown()


@pytest.fixture(autouse=True)
def _fresh_key_home(monkeypatch, tmp_path):
    monkeypatch.setattr(minted_credentials, "key_home", None)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


def _fixture(tmp_path, doc=None, service="sqs", stem="list-queues"):
    path = tmp_path / "wire" / service / f"{stem}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc if doc is not None else FIXTURE))
    return path


def _run(path, endpoint, tmp_path, *extra):
    report = tmp_path / "report.json"
    argv = ["run", str(path), "--endpoint", endpoint, "--auth", "off", "--report", str(report)]
    code = main([*argv, *extra])
    return code, json.loads(report.read_text())


def test_a_json_file_under_a_wire_directory_is_a_wire_fixture(tmp_path):
    assert is_wire_fixture(_fixture(tmp_path))
    assert not is_wire_fixture(tmp_path / "behavioral" / "sqs" / "check_x.py")
    assert not is_wire_fixture(tmp_path / "elsewhere" / "x.json")


def test_a_matching_answer_passes_with_exit_0_and_a_wire_report(tmp_path, capsys):
    with _Emulator(body={"QueueUrls": []}) as emulator:
        code, report = _run(_fixture(tmp_path), emulator.url, tmp_path)
    assert code == EXIT_PASS
    assert emulator.seen[0][1]["X-Amz-Target"] == "AmazonSQS.ListQueues"
    assert report["schema"] == REPORT_SCHEMA and report["kind"] == "wire"
    fixture = report["fixture"]
    assert (fixture["fixture_id"], fixture["service"]) == ("sqs-list-queues", "sqs")
    assert (fixture["verdict"], fixture["kind"]) == ("passed", "passed")
    assert fixture["budget_s"] == FIXTURE_BUDGET_S
    assert fixture["score"]["passed"] == fixture["score"]["total"] == 1
    assert [s["passed"] for s in fixture["steps"]] == [True]
    assert "[wire/sqs] sqs-list-queues ... PASS (1/1 steps" in capsys.readouterr().out


def test_a_diverging_answer_fails_with_exit_11_and_names_the_step(tmp_path, capsys):
    with _Emulator(body={"QueueUrls": ["https://127.0.0.1/q"]}) as emulator:
        code, report = _run(_fixture(tmp_path), emulator.url, tmp_path)
    assert code == EXIT_FAILED
    fixture = report["fixture"]
    assert (fixture["verdict"], fixture["kind"]) == ("failed", "failed")
    assert fixture["steps"][0]["diffs"] and fixture["steps"][0]["passed"] is False
    assert fixture["detail"].startswith("step 1 task/sqs.ListQueues: $.QueueUrls")
    assert "FAILED" in capsys.readouterr().out


def test_a_wrong_status_fails_and_an_unrouted_operation_is_not_implemented(tmp_path):
    body = {"__type": "UnknownOperationException", "message": "no"}
    with _Emulator(status=400, body=body) as emulator:
        code, report = _run(_fixture(tmp_path), emulator.url, tmp_path)
    assert code == EXIT_FAILED
    assert report["fixture"]["kind"] == "not_implemented"
    assert "status 400, expected 200" in report["fixture"]["detail"]


def test_nothing_listening_is_an_error_not_a_measurement(tmp_path, monkeypatch):
    monkeypatch.setattr("fidelity_tests_runner.wire.caller.TRANSPORT_RETRY_WAITS", ())
    code, report = _run(_fixture(tmp_path), "http://127.0.0.1:9", tmp_path)
    assert code == EXIT_ERROR
    assert (report["fixture"]["verdict"], report["fixture"]["kind"]) == ("error", "not_up")


def test_the_timeout_is_the_fixture_budget(tmp_path, monkeypatch):
    seen = {}
    real = wire_run.replay_documents

    def spy(*args, **kwargs):
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(wire_run, "replay_documents", spy)
    with _Emulator(body={"QueueUrls": []}) as emulator:
        code, report = _run(_fixture(tmp_path), emulator.url, tmp_path, "--timeout", "42")
    assert code == EXIT_PASS and seen["budget_s"] == 42 and report["fixture"]["budget_s"] == 42


@pytest.mark.parametrize(
    "mutate,why",
    [
        (lambda d: d.pop("schema"), "schema None, not sim2real-fixture/v3"),
        (lambda d: d.update(schema="sim2real-fixture/v2"), "not sim2real-fixture/v3"),
    ],
)
def test_a_fixture_that_is_not_a_v3_document_is_an_input_error_and_nothing_is_sent(
    tmp_path, capsys, mutate, why
):
    doc = copy.deepcopy(FIXTURE)
    mutate(doc)
    with _Emulator() as emulator:
        with pytest.raises(SystemExit) as exit_info:
            main(["run", str(_fixture(tmp_path, doc)), "--endpoint", emulator.url, "--auth", "off"])
    assert exit_info.value.code == 2 and emulator.seen == []
    assert why in capsys.readouterr().err


def test_a_valid_fixture_the_engine_cannot_replay_is_an_input_error(tmp_path, capsys):
    doc = copy.deepcopy(FIXTURE)
    doc["steps"][0]["poll"] = {
        "path": "$.QueueUrls",
        "until_count": 1,
        "max_attempts": 2,
        "delay": 1,
    }
    with pytest.raises(SystemExit) as exit_info:
        main(
            [
                "run",
                str(_fixture(tmp_path, doc)),
                "--endpoint",
                "http://127.0.0.1:9",
                "--auth",
                "off",
            ]
        )
    assert exit_info.value.code == 2
    assert "cannot be replayed" in capsys.readouterr().err


def test_a_file_that_is_not_json_is_an_input_error(tmp_path, capsys):
    path = _fixture(tmp_path)
    path.write_text("{not json")
    with pytest.raises(SystemExit) as exit_info:
        main(["run", str(path), "--endpoint", "http://127.0.0.1:9", "--auth", "off"])
    assert exit_info.value.code == 2 and "not a JSON document" in capsys.readouterr().err


@pytest.mark.parametrize(
    "flag",
    [
        ["--retry-timeout"],
        ["--strict-cleanup"],
        ["--execute-api-url", "http://x/{api_id}"],
        ["--cleanup-timeout", "30"],
    ],
)
def test_an_option_only_a_fidelity_test_uses_is_refused_for_a_fixture(tmp_path, capsys, flag):
    with pytest.raises(SystemExit) as exit_info:
        main(["run", str(_fixture(tmp_path)), "--endpoint", "http://127.0.0.1:9", *flag])
    assert exit_info.value.code == 2 and "not to a wire fidelity test" in capsys.readouterr().err


def test_a_non_loopback_endpoint_is_refused_before_anything_is_read(tmp_path, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["run", str(_fixture(tmp_path)), "--endpoint", "https://sqs.us-west-2.amazonaws.com"])
    assert exit_info.value.code == 2


# --------------------------------------------------------------------------- manifest


def test_the_manifest_names_a_fixture_by_its_wire_row(tmp_path):
    path = _fixture(tmp_path, stem="x")
    rows = [
        {
            "kind": "wire",
            "fixture_id": "sqs/x",
            "path": "wire/sqs/x.json",
            "service": "sqs",
            "operations": ["sqs:ListQueues"],
            "labels": ["plane:control"],
        },
        {"check_id": "sqs.y", "path": "behavioral/sqs/check_y.py", "service": "sqs"},
        {"kind": "behavioral", "check_id": "sqs.z", "path": "behavioral/sqs/check_z.py"},
    ]
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text("".join(json.dumps(r) + "\n" for r in rows))
    suite_manifest.rows.cache_clear()
    assert manifest_row(path)["fixture_id"] == "sqs/x"
    # Behavioral rows, with or without a kind, give check IDs; a wire row gives none.
    for name, check_id in (("check_y.py", "sqs.y"), ("check_z.py", "sqs.z")):
        test = tmp_path / "behavioral" / "sqs" / name
        test.parent.mkdir(parents=True, exist_ok=True)
        test.write_text("def run(ctx):\n    pass\n")
        assert manifest_check_id(test) == check_id
    assert manifest_check_id(path) == ""
    with _Emulator(body={"QueueUrls": []}) as emulator:
        _, report = _run(path, emulator.url, tmp_path)
    assert report["fixture"]["fixture_id"] == "sqs/x"


# --------------------------------------------------------------------------- summarize


def _wire_report(fixture_id, service, kind, passed, total):
    verdict = {"passed": "passed", "not_up": "error"}.get(kind, "failed")
    fixture = {
        "fixture_id": fixture_id,
        "service": service,
        "verdict": verdict,
        "kind": kind,
        "score": {"passed": passed, "total": total},
    }
    return {"schema": REPORT_SCHEMA, "kind": "wire", "fixture": fixture}


def _behavioral_report(check_id, service, kind):
    check = {"check_id": check_id, "service": service, "kind": kind}
    return {"schema": REPORT_SCHEMA, "kind": "behavioral", "check": check}


def test_summarize_scores_tests_fixtures_and_steps_apart(tmp_path, capsys):
    reports = [
        _behavioral_report("sqs.a", "sqs", "passed"),
        _behavioral_report("sqs.b", "sqs", "failed"),
        {"schema": REPORT_SCHEMA, "check": {"check_id": "s3.c", "service": "s3", "kind": "passed"}},
        _wire_report("sqs/x", "sqs", "passed", 4, 4),
        _wire_report("sqs/y", "sqs", "failed", 1, 4),
        _wire_report("s3/z", "s3", "failed", 3, 6),
        _wire_report("s3/down", "s3", "not_up", 0, 2),
    ]
    for i, r in enumerate(reports):
        (tmp_path / f"r{i}.json").write_text(json.dumps(r))
    summary, problems = summarize([str(tmp_path)])
    assert not problems
    assert (summary["n"], summary["passed"]) == (3, 2)
    wire = summary["wire"]
    assert (wire["fixtures"]["n"], wire["fixtures"]["passed"]) == (3, 1)
    assert wire["fixtures"]["excluded_by_kind"]["not_up"] == 1
    assert wire["steps"] == {"n": 14, "passed": 8, "pass_rate": round(8 / 14, 4)}
    assert wire["by_service"]["sqs"]["steps"] == {"n": 8, "passed": 5, "pass_rate": 0.625}
    assert wire["by_service"]["s3"]["fixtures"]["n"] == 1
    assert main(["summarize", str(tmp_path), "--by-service"]) == 0
    rows = [line.split()[:7] for line in capsys.readouterr().out.splitlines()]
    assert ["all", "behavioral", "3", "3", "2", "0.6667"] in [r[:6] for r in rows]
    assert ["all", "wire", "3", "4", "1", "0.3333"] in [r[:6] for r in rows]
    assert ["all", "wire", "steps", "14", "14", "8", "0.5714"] in rows
    assert ["sqs", "wire", "2", "2", "1", "0.5000"] in [r[:6] for r in rows]
    assert ["sqs", "wire", "steps", "8", "8", "5", "0.6250"] in rows


def test_summarize_names_a_wire_report_without_a_fixture(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"schema": REPORT_SCHEMA, "kind": "wire"}))
    summary, problems = summarize([str(tmp_path)])
    assert len(problems) == 1 and summary["wire"]["fixtures"]["n_total"] == 0
