"""describe-connection-function-live-stage-before-publish-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-connection-function-live-stage-before-publish-rejected"
GROUP = "connection-functions"
SERVICES = ["cloudfront"]

_HANDLER = b"""function connectionHandler(connection) {
    connection.allow();
}
"""
_NOT_FOUND = "The specified connection function does not exist."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _remove_function(cf, fn_id: str) -> None:
    """Delete the function under its current ETag; already gone is fine."""
    try:
        etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
        cf.delete_connection_function(Id=fn_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _ids_in_stage(cf, stage: str) -> set:
    """Ids of every connection function ListConnectionFunctions reports in ``stage``, all pages."""
    ids, marker = set(), None
    while True:
        kwargs = {"Stage": stage, "MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_connection_functions(**kwargs)
        ids.update(item["Id"] for item in page.get("ConnectionFunctions", []))
        marker = page.get("NextMarker")
        if not marker:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A connection function has no LIVE stage until it is published: describing LIVE is refused
    with EntityNotFound while DEVELOPMENT reads, publishing makes the same call succeed, and after
    delete neither stage reads.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-connfn-live-")
    created = cf.create_connection_function(
        Name=name,
        ConnectionFunctionConfig={"Comment": "allows every viewer connection", "Runtime": "cloudfront-js-2.0"},
        ConnectionFunctionCode=_HANDLER,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    fn_id = created["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(lambda f=fn_id: _remove_function(cf, f))

    dev = cf.describe_connection_function(Identifier=fn_id, Stage="DEVELOPMENT")
    dev_summary = dev["ConnectionFunctionSummary"]
    assert dev_summary["Stage"] == "DEVELOPMENT", f"DEVELOPMENT describe reported stage {dev_summary['Stage']!r}"
    assert dev_summary["Name"] == name, f"DEVELOPMENT describe reported name {dev_summary['Name']!r}"

    before = _refusal(lambda: cf.describe_connection_function(Identifier=fn_id, Stage="LIVE"))
    assert before == ("EntityNotFound", _NOT_FOUND), (
        f"describing the LIVE stage of an unpublished function answered {before!r}"
    )
    assert fn_id not in _ids_in_stage(cf, "LIVE"), "an unpublished function is listed in the LIVE stage"
    assert fn_id in _ids_in_stage(cf, "DEVELOPMENT"), "the created function is not listed in DEVELOPMENT"

    published = cf.publish_connection_function(Id=fn_id, IfMatch=dev["ETag"])
    assert published["ConnectionFunctionSummary"]["Stage"] == "LIVE", (
        f"publish reported stage {published['ConnectionFunctionSummary']['Stage']!r}, expected 'LIVE'"
    )

    live = cf.describe_connection_function(Identifier=fn_id, Stage="LIVE")["ConnectionFunctionSummary"]
    assert live["Stage"] == "LIVE", f"LIVE describe after publish reported stage {live['Stage']!r}"
    assert live["Id"] == fn_id and live["Name"] == name, "LIVE describe after publish names another function"
    assert fn_id in _ids_in_stage(cf, "LIVE"), "the published function is not listed in the LIVE stage"

    _remove_function(cf, fn_id)
    for stage in ("DEVELOPMENT", "LIVE"):
        gone = _refusal(lambda s=stage: cf.describe_connection_function(Identifier=fn_id, Stage=s))
        assert gone == ("EntityNotFound", _NOT_FOUND), (
            f"describing the {stage} stage of the deleted function answered {gone!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
