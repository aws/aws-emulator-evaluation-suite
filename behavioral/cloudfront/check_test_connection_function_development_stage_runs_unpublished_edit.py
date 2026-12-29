"""test-connection-function-development-stage-runs-unpublished-edit."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-connection-function-development-stage-runs-unpublished-edit"
GROUP = "state-machine"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"
_FUNCTION_ID = re.compile(r"cf_[A-Za-z0-9]{1,61}")  # cf_ and alphanumerics, 64 at most
_EVENT = json.dumps({"clientIp": "192.0.2.10", "connectionId": "edition-probe"}).encode()


def _source(edition: str) -> bytes:
    return (
        "function connectionHandler(connection) {\n"
        f"    console.log('running edition {edition}');\n"
        "    connection.allow();\n"
        "}\n"
    ).encode()


def _code(cf, fn_id: str, stage: str) -> bytes:
    body = cf.get_connection_function(Identifier=fn_id, Stage=stage)["ConnectionFunctionCode"]
    return body.read() if hasattr(body, "read") else body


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """TestConnectionFunction runs the DEVELOPMENT copy, by default too: after a publish and an
    edit, a test runs the edited code while a LIVE-stage test still runs the published code.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/test-connection-functions.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfdev")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "edition one", "Runtime": _RUNTIME},
        ConnectionFunctionCode=_source("one"),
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
    updated = cf.update_connection_function(
        Id=fn_id,
        IfMatch=created["ETag"],
        ConnectionFunctionConfig={"Comment": "edition two", "Runtime": _RUNTIME},
        ConnectionFunctionCode=_source("two"),
    )
    dev_etag = updated["ETag"]
    assert dev_etag != live_etag, "the edit left the DEVELOPMENT ETag equal to the LIVE one"

    # The stored copies the tests are expected to run, read independently of any test.
    assert _code(cf, fn_id, "DEVELOPMENT") == _source("two"), "DEVELOPMENT does not hold the edit"
    assert _code(cf, fn_id, "LIVE") == _source("one"), "LIVE does not hold the published code"

    explicit = cf.test_connection_function(
        Id=fn_id, IfMatch=dev_etag, ConnectionObject=_EVENT, Stage="DEVELOPMENT"
    )["ConnectionFunctionTestResult"]
    implicit = cf.test_connection_function(
        Id=fn_id, IfMatch=dev_etag, ConnectionObject=_EVENT
    )["ConnectionFunctionTestResult"]
    live = cf.test_connection_function(
        Id=fn_id, IfMatch=live_etag, ConnectionObject=_EVENT, Stage="LIVE"
    )["ConnectionFunctionTestResult"]

    for label, result, edition, stage in (
        ("Stage=DEVELOPMENT", explicit, "two", "DEVELOPMENT"),
        ("no Stage", implicit, "two", "DEVELOPMENT"),
        ("Stage=LIVE", live, "one", "LIVE"),
    ):
        logs = result.get("ConnectionFunctionExecutionLogs")
        assert logs == [f"running edition {edition}"], f"a test with {label} logged {logs!r}"
        summary = result["ConnectionFunctionSummary"]
        assert (summary["Stage"], summary["ConnectionFunctionConfig"]["Comment"]) == (
            stage,
            f"edition {edition}",
        ), f"a test with {label} reported the summary of {summary!r}"
        assert result.get("ConnectionFunctionErrorMessage", "") == "", (
            f"a test with {label} reported the error {result.get('ConnectionFunctionErrorMessage')!r}"
        )
        output = json.loads(result["ConnectionFunctionOutput"])
        assert output["connectionStatus"] == "ALLOWED", f"a test with {label} output {output!r}"

    # Testing never promotes: the LIVE copy is still the published code afterwards.
    assert _code(cf, fn_id, "LIVE") == _source("one"), "a DEVELOPMENT test changed the LIVE code"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
