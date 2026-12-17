"""function-update-without-code-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-update-without-code-rejected"
GROUP = "functions"
SERVICES = ["cloudfront"]

_SOURCE = b"function handler(event) {\n  return event.request;\n}\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out.get('FunctionSummary')!r}")


def _drop_function(cf, name: str) -> None:
    try:
        etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _development(cf, name: str) -> tuple[bytes, str, str]:
    """(code bytes, comment, ETag) of the function's DEVELOPMENT stage."""
    got = cf.get_function(Name=name, Stage="DEVELOPMENT")
    described = cf.describe_function(Name=name, Stage="DEVELOPMENT")
    comment = described["FunctionSummary"]["FunctionConfig"]["Comment"]
    return got["FunctionCode"].read(), comment, described["ETag"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunction must carry the function code even when it does not change: a request that
    omits it is refused and the DEVELOPMENT stage keeps its code, comment and ETag.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    raw = ctx.client("cloudfront", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-fncode-")

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "first edition", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_SOURCE,
    )
    ctx.on_cleanup(lambda: _drop_function(cf, name))
    created_etag = created["ETag"]

    code, message = _refusal(
        lambda: raw.update_function(
            Name=name,
            IfMatch=created_etag,
            FunctionConfig={"Comment": "second edition", "Runtime": "cloudfront-js-2.0"},
        )
    )
    assert (code, message) == (
        "MalformedXML",
        "1 validation error detected: Value at 'functionCode' failed to satisfy constraint: "
        "Member must not be null",
    ), (
        f"an update without FunctionCode answered {(code, message)!r}"
    )

    body, comment, etag = _development(cf, name)
    assert body == _SOURCE, f"the refused update changed the stored code to {body!r}"
    assert comment == "first edition", f"the refused update changed the comment to {comment!r}"
    assert etag == created_etag, "the refused update advanced the function's ETag"

    updated = cf.update_function(
        Name=name,
        IfMatch=created_etag,
        FunctionConfig={"Comment": "second edition", "Runtime": "cloudfront-js-2.0"},
        FunctionCode=_SOURCE,
    )
    assert updated["ETag"] != created_etag, "an accepted update kept the creation ETag"

    body, comment, etag = _development(cf, name)
    assert body == _SOURCE, f"resending the unchanged code stored {body!r}"
    assert comment == "second edition", f"the accepted update left the comment at {comment!r}"
    assert etag == updated["ETag"], "DescribeFunction's ETag is not the one UpdateFunction returned"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
