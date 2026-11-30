"""function-update-with-superseded-etag-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-update-with-superseded-etag-rejected"
GROUP = "origin-error-fix"
SERVICES = ["cloudfront"]

_PRECONDITION_MESSAGE = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)
_INVALID_IFMATCH_MESSAGE = "The If-Match version is missing or not valid for the resource."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stale or missing If-Match on UpdateFunction is refused, leaving the current code and ETag in
    place; the identical update then succeeds once it presents the current ETag.
    """
    cf = ctx.client("cloudfront")
    name, etag = _function(ctx, "function handler(event) { return event.request; }")
    cfg = {"Comment": "sim2real tenant rewrite", "Runtime": "cloudfront-js-2.0"}
    new = cf.update_function(Name=name, IfMatch=etag, FunctionConfig=cfg,
                             FunctionCode=_REWRITE_SRC.encode("utf-8"))["ETag"]
    assert new != etag, f"UpdateFunction did not mint a new ETag ({new!r})"

    code, message = _error(lambda: cf.update_function(
        Name=name, IfMatch=etag, FunctionConfig=cfg,
        FunctionCode=b"function handler(event) { return event.request; }"))
    assert (code, message) == ("PreconditionFailed", _PRECONDITION_MESSAGE), (
        f"the superseded-ETag update returned {code!r}/{message!r}"
    )

    code, message = _error(lambda: cf.update_function(
        Name=name, IfMatch="", FunctionConfig=cfg,
        FunctionCode=b"function handler(e) { return e.request; }"))
    assert (code, message) == ("InvalidIfMatchVersion", _INVALID_IFMATCH_MESSAGE), (
        f"the no-If-Match update returned {code!r}/{message!r}"
    )

    still = cf.get_function(Name=name, Stage="DEVELOPMENT")
    assert still["FunctionCode"].read().decode("utf-8") == _REWRITE_SRC, "a refused update changed the code"
    assert still["ETag"] == new, f"the ETag moved to {still['ETag']!r} after refused updates"

    retried = cf.update_function(Name=name, IfMatch=new, FunctionConfig=cfg,
                                 FunctionCode=_RETRY_SRC.encode("utf-8"))["ETag"]
    assert retried != new, f"the retried update with the current ETag did not mint a new ETag ({retried!r})"
    got = cf.get_function(Name=name, Stage="DEVELOPMENT")
    assert got["FunctionCode"].read().decode("utf-8") == _RETRY_SRC, "the retried update's code did not apply"
    assert got["ETag"] == retried, f"the ETag is {got['ETag']!r}, not the retried update's {retried!r}"


#: A viewer-request CloudFront Function that maps a directory-style URI onto its index document
#: before the request reaches the S3 REST origin.
_REWRITE_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'index.html';
    } else if (!uri.includes('.')) {
        request.uri += '/index.html';
    }
    return request;
}
"""

#: The same rewrite, retried once the operator presents the current ETag.
_RETRY_SRC = """function handler(event) {
    var request = event.request;
    var uri = request.uri;
    if (uri.endsWith('/')) {
        request.uri += 'index.html';
    } else if (!uri.includes('.')) {
        request.uri += '/index.html';
    }
    return request;
}
// retried
"""


def _function(ctx, src: str, prefix: str = "sim2real-cf-fn-") -> tuple[str, str]:
    """Create a cloudfront-js-2.0 function in DEVELOPMENT; return (name, ETag). Cleanup registered."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name(prefix)
    made = cf.create_function(Name=name, FunctionConfig={
        "Comment": "sim2real tenant rewrite", "Runtime": "cloudfront-js-2.0",
    }, FunctionCode=src.encode("utf-8"),
        Tags={"Items": [{"Key": "sim2real", "Value": "true"}]})
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    return name, made["ETag"]


def _drop_function(ctx, name: str) -> None:
    cf = ctx.client("cloudfront")
    try:
        etag = cf.describe_function(Name=name)["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
