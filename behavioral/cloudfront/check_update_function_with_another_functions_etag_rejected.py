"""update-function-with-another-functions-etag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-with-another-functions-etag-rejected"
GROUP = "concurrency-token"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"


def _code(label: str) -> bytes:
    return (
        "function handler(event) {\n"
        "  var req = event.request;\n"
        f"  req.headers['x-edition'] = {{value: '{label}'}};\n"
        "  return req;\n"
        "}\n"
    ).encode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_function(cf, name: str) -> None:
    cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])


def _state(cf, name: str) -> tuple:
    """(ETag, Comment, code) of the function's DEVELOPMENT stage."""
    got = cf.get_function(Name=name, Stage="DEVELOPMENT")
    comment = cf.describe_function(Name=name)["FunctionSummary"]["FunctionConfig"]["Comment"]
    return got["ETag"], comment, got["FunctionCode"].read()


def _edit(cf, name: str, etag: str, label: str):
    return cf.update_function(
        Name=name, IfMatch=etag,
        FunctionConfig={"Comment": label, "Runtime": _RUNTIME},
        FunctionCode=_code(label),
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunction checks If-Match against the named function's own version: the current ETag
    of another function, one edit ahead, is refused with neither changed; the own ETag applies.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    holder = ctx.unique_name("sim2real-fnholder-")
    target = ctx.unique_name("sim2real-fntarget-")

    for name in (holder, target):
        cf.create_function(
            Name=name,
            FunctionConfig={"Comment": "v1", "Runtime": _RUNTIME},
            FunctionCode=_code("v1"),
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )
        ctx.on_cleanup(_teardown(lambda n=name: _drop_function(cf, n), "NoSuchFunctionExists"))

    # Move the holder one edit ahead, so its current ETag is not the target's current one.
    _edit(cf, holder, _state(cf, holder)[0], "v2")
    holder_before = _state(cf, holder)
    target_before = _state(cf, target)
    assert holder_before[1:] == ("v2", _code("v2")), "the holder's own edit did not apply"
    assert holder_before[0] != target_before[0], (
        "the holder's ETag after an edit equals the unedited target's ETag"
    )

    code, message = _refusal(lambda: _edit(cf, target, holder_before[0], "v2"))
    assert (code, message) == (
        "PreconditionFailed",
        "The request failed because it didn't meet the preconditions in one or more request-header fields.",
    ), f"UpdateFunction with another function's current ETag answered {(code, message)!r}"

    assert _state(cf, target) == target_before, (
        "the refused update changed the named function's ETag, comment or code"
    )
    assert _state(cf, holder) == holder_before, (
        "the refused update changed the function whose ETag it carried"
    )

    accepted = _edit(cf, target, target_before[0], "v2")["FunctionSummary"]
    assert (accepted["Name"], accepted["Status"], accepted["FunctionMetadata"]["Stage"]) == (
        target, "UNPUBLISHED", "DEVELOPMENT"
    ), (
        f"the accepted UpdateFunction returned Name/Status/Stage "
        f"{(accepted['Name'], accepted['Status'], accepted['FunctionMetadata']['Stage'])!r}"
    )
    etag, comment, body = _state(cf, target)
    assert (comment, body) == ("v2", _code("v2")), (
        f"the update with the function's own ETag left Comment {comment!r} and code {body!r}"
    )
    assert etag != target_before[0], "the accepted update kept the target's old ETag"
    assert _state(cf, holder) == holder_before, "updating one function changed the other"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
