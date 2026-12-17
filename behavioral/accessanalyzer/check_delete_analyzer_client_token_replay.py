"""delete-analyzer-client-token-replay."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-analyzer-client-token-replay"
GROUP = "idempotency"
SERVICES = ["accessanalyzer"]


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"call was expected to be refused but answered {answer!r}")


def _await_active(aa, name: str, budget_s: float = 120.0) -> dict:
    """GetAnalyzer until the analyzer leaves CREATING; raise when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        analyzer = aa.get_analyzer(analyzerName=name)["analyzer"]
        if analyzer["status"] != "CREATING":
            return analyzer
        if time.monotonic() > deadline:
            raise AssertionError(f"analyzer still CREATING after {budget_s}s")
        time.sleep(2)


def _await_gone(aa, name: str, budget_s: float = 60.0):
    """GetAnalyzer until it is refused; return the refusal's (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            aa.get_analyzer(analyzerName=name)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"GetAnalyzer still answers {budget_s}s after DeleteAnalyzer")
        time.sleep(2)


def _drop_analyzer(aa, name: str) -> None:
    try:
        aa.delete_analyzer(analyzerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control", "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """DeleteAnalyzer replayed with its first call's clientToken answers success again without a
    second effect, while a delete under a fresh token of the gone analyzer is ResourceNotFoundException.
    """
    aa = ctx.client("accessanalyzer")
    name = ctx.unique_name("sim2real-aa-deltoken-")
    aa.create_analyzer(analyzerName=name, type="ACCOUNT", tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_analyzer(aa, n))
    analyzer = _await_active(aa, name)
    assert analyzer["status"] == "ACTIVE", f"analyzer settled at {analyzer['status']!r}, not ACTIVE"

    token = str(uuid.uuid4())
    first = aa.delete_analyzer(analyzerName=name, clientToken=token)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 200, first["ResponseMetadata"]
    gone = _await_gone(aa, name)
    assert gone == ("ResourceNotFoundException", "Analyzer not found"), gone

    replay = aa.delete_analyzer(analyzerName=name, clientToken=token)
    assert replay["ResponseMetadata"]["HTTPStatusCode"] == 200, replay["ResponseMetadata"]

    still_gone = _refusal(lambda: aa.get_analyzer(analyzerName=name))
    assert still_gone == ("ResourceNotFoundException", "Analyzer not found"), still_gone
    listed = [a["name"] for p in aa.get_paginator("list_analyzers").paginate(type="ACCOUNT")
              for a in p["analyzers"]]
    assert name not in listed, f"deleted analyzer still listed among {len(listed)} ACCOUNT analyzers"

    fresh = _refusal(lambda: aa.delete_analyzer(analyzerName=name, clientToken=str(uuid.uuid4())))
    assert fresh == ("ResourceNotFoundException", "Analyzer not found"), fresh


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
