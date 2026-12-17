"""deleted-published-connection-function-refused-in-both-stages."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-published-connection-function-refused-in-both-stages"
GROUP = "lifecycle"
SERVICES = ["cloudfront"]

_ID_FORM = r"cf_[A-Za-z0-9]+"
_GONE = "The specified connection function does not exist."
_SOURCE = (
    b"async function connectionHandler(connection) {\n"
    b"    connection.allow();\n"
    b"}\n"
)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _read_code(resp) -> bytes:
    body = resp["ConnectionFunctionCode"]
    return body.read() if hasattr(body, "read") else body


def _create(cf, name: str):
    return cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "published then deleted", "Runtime": "cloudfront-js-2.0"},
        ConnectionFunctionCode=_SOURCE,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )


def _drop(cf, fn_id: str) -> None:
    """Delete the function with its current ETag; a missing one is already gone."""
    try:
        etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
        cf.delete_connection_function(Id=fn_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a published connection function removes its LIVE copy as well as DEVELOPMENT:
    reads of either stage and a re-publish are refused, and the name can be reused at once.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cfn-pub").replace("-", "")[:64]

    first = _create(cf, name)
    fn_id = first["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(lambda fid=fn_id: _drop(cf, fid))
    assert re.fullmatch(_ID_FORM, fn_id), f"connection function Id is not cf_<alphanumerics> (length {len(fn_id)})"

    published = cf.publish_connection_function(Id=fn_id, IfMatch=first["ETag"])
    assert published["ConnectionFunctionSummary"]["Stage"] == "LIVE", (
        f"publish answered Stage {published['ConnectionFunctionSummary']['Stage']!r}"
    )
    # Positive control: before the delete, the LIVE stage serves the published code.
    live = cf.get_connection_function(Identifier=fn_id, Stage="LIVE")
    assert _read_code(live) == _SOURCE, "the LIVE stage did not serve the published code"

    etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
    cf.delete_connection_function(Id=fn_id, IfMatch=etag)

    for stage in ("DEVELOPMENT", "LIVE"):
        got = _refusal(lambda s=stage: cf.get_connection_function(Identifier=fn_id, Stage=s))
        assert got == ("EntityNotFound", _GONE), f"GetConnectionFunction Stage={stage} after delete: {got!r}"
        got = _refusal(lambda s=stage: cf.describe_connection_function(Identifier=fn_id, Stage=s))
        assert got == ("EntityNotFound", _GONE), f"DescribeConnectionFunction Stage={stage} after delete: {got!r}"

    republish = _refusal(lambda: cf.publish_connection_function(Id=fn_id, IfMatch=etag))
    assert republish == ("EntityNotFound", _GONE), f"publish of the deleted function: {republish!r}"

    second = _create(cf, name)
    second_id = second["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(lambda fid=second_id: _drop(cf, fid))
    assert re.fullmatch(_ID_FORM, second_id), (
        f"re-created connection function Id is not cf_<alphanumerics> (length {len(second_id)})"
    )
    assert second_id != fn_id, "a re-created function reused the deleted function's Id"
    fresh = cf.describe_connection_function(Identifier=second_id)["ConnectionFunctionSummary"]
    assert (fresh["Name"], fresh["Stage"]) == (name, "DEVELOPMENT"), (
        f"re-created function reads Name/Stage {(fresh['Name'], fresh['Stage'])!r}"
    )
    live_again = _refusal(lambda: cf.get_connection_function(Identifier=second_id, Stage="LIVE"))
    assert live_again == ("EntityNotFound", _GONE), (
        f"the re-created, unpublished function has no LIVE copy, got {live_again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
