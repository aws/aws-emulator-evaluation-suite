"""test-connection-function-live-stage-rejects-development-etag."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-connection-function-live-stage-rejects-development-etag"
GROUP = "versioning"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"
_FUNCTION_ID = re.compile(r"cf_[A-Za-z0-9]{1,61}")  # cf_ and alphanumerics, 64 at most
_EVENT = json.dumps({"clientIp": "192.0.2.20"}).encode()
_PRECONDITION = "Your request is missing requirements for this operation. Update your request and try again."


def _source(label: str) -> bytes:
    return (
        "function connectionHandler(connection) {\n"
        f"    console.log('{label}');\n"
        "    connection.allow();\n"
        "}\n"
    ).encode()


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _live_etag(cf, fn_id: str) -> str:
    """The LIVE stage's ETag, read until the published copy is visible (bounded)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return cf.describe_connection_function(Identifier=fn_id, Stage="LIVE")["ETag"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _delete_function(cf, fn_id: str) -> None:
    """Delete the function under its current DEVELOPMENT ETag; gone already is fine."""
    try:
        etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return
        raise
    cf.delete_connection_function(Id=fn_id, IfMatch=etag)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each stage of a connection function has its own ETag: after an edit, a LIVE-stage test under
    the DEVELOPMENT ETag is refused PreconditionFailed, and under the LIVE ETag it runs the
    published code."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfetag")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "published edition", "Runtime": _RUNTIME},
        ConnectionFunctionCode=_source("published edition"),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    summary = created["ConnectionFunctionSummary"]
    fn_id = summary["Id"]
    ctx.on_cleanup(lambda i=fn_id: _delete_function(cf, i))
    assert isinstance(fn_id, str) and _FUNCTION_ID.fullmatch(fn_id), (
        f"create returned an Id that is not cf_<alphanumerics>: {fn_id!r}"
    )
    assert (summary["Name"], summary["Stage"]) == (name, "DEVELOPMENT"), (
        f"create echoed Name/Stage {(summary['Name'], summary['Stage'])!r}"
    )
    assert isinstance(created["ETag"], str) and created["ETag"], (
        f"create returned ETag {created['ETag']!r}"
    )

    cf.publish_connection_function(Id=fn_id, IfMatch=created["ETag"])
    live_etag = _live_etag(cf, fn_id)
    dev_etag = cf.update_connection_function(
        Id=fn_id,
        IfMatch=created["ETag"],
        ConnectionFunctionConfig={"Comment": "draft edition", "Runtime": _RUNTIME},
        ConnectionFunctionCode=_source("draft edition"),
    )["ETag"]
    assert dev_etag != live_etag, "the edit left the DEVELOPMENT ETag equal to the LIVE one"

    # Positive control: the DEVELOPMENT ETag is accepted on its own stage.
    draft = cf.test_connection_function(
        Id=fn_id, IfMatch=dev_etag, ConnectionObject=_EVENT, Stage="DEVELOPMENT"
    )["ConnectionFunctionTestResult"]
    draft_logs = draft.get("ConnectionFunctionExecutionLogs")
    assert draft_logs == ["draft edition"], f"the DEVELOPMENT test logged {draft_logs!r}"

    got = _error(
        lambda: cf.test_connection_function(
            Id=fn_id, IfMatch=dev_etag, ConnectionObject=_EVENT, Stage="LIVE"
        )
    )
    assert got == ("PreconditionFailed", _PRECONDITION), (
        f"a LIVE test under the DEVELOPMENT ETag answered {got!r}"
    )

    # The refusal changed nothing: the LIVE stage keeps its ETag and the published code.
    live = cf.describe_connection_function(Identifier=fn_id, Stage="LIVE")
    assert live["ETag"] == live_etag, "the refused test moved the LIVE ETag"
    assert live["ConnectionFunctionSummary"]["ConnectionFunctionConfig"]["Comment"] == (
        "published edition"
    ), f"the LIVE stage now reads {live['ConnectionFunctionSummary']!r}"

    # The identical call under the LIVE ETag runs the published code.
    published = cf.test_connection_function(
        Id=fn_id, IfMatch=live_etag, ConnectionObject=_EVENT, Stage="LIVE"
    )["ConnectionFunctionTestResult"]
    published_logs = published.get("ConnectionFunctionExecutionLogs")
    assert published_logs == ["published edition"], f"the LIVE test logged {published_logs!r}"
    assert published["ConnectionFunctionSummary"]["Stage"] == "LIVE", (
        f"the LIVE test reported {published['ConnectionFunctionSummary']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
