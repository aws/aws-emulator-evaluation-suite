"""function-update-after-publish-reports-development-stage."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-update-after-publish-reports-development-stage"
GROUP = "lifecycle"
SERVICES = ["cloudfront"]

_FIRST = b"function handler(event) { return event.request; }\n"
_SECOND = (
    b"function handler(event) {\n"
    b"  var r = event.request;\n"
    b"  r.headers['x-edited'] = { value: 'yes' };\n"
    b"  return r;\n"
    b"}\n"
)


def _drop_function(cf, name: str) -> None:
    """Delete the function at its current DEVELOPMENT ETag; a missing function is done."""
    try:
        etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
        cf.delete_function(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchFunctionExists":
            raise


def _meta(cf, name: str, stage: str) -> tuple[dict, str]:
    resp = cf.describe_function(Name=name, Stage=stage)
    return resp["FunctionSummary"], resp["ETag"]


def _view(summary: dict) -> tuple[str, str]:
    return summary["FunctionMetadata"]["Stage"], summary["Status"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFunction on a published function lands in the DEVELOPMENT stage under a new ETag;
    the LIVE stage keeps the published code, and each stage reports its own Stage and Status.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cffn-stage-")
    config = {"Comment": "stage after update", "Runtime": "cloudfront-js-2.0"}

    created = cf.create_function(Name=name, FunctionConfig=config, FunctionCode=_FIRST)
    ctx.on_cleanup(lambda: _drop_function(cf, name))
    cf.publish_function(Name=name, IfMatch=created["ETag"])
    published, published_etag = _meta(cf, name, "DEVELOPMENT")

    updated = cf.update_function(
        Name=name, IfMatch=published_etag, FunctionConfig=config, FunctionCode=_SECOND
    )
    dev, dev_etag = _meta(cf, name, "DEVELOPMENT")
    live, _ = _meta(cf, name, "LIVE")
    seen = {
        "created": _view(created["FunctionSummary"]),
        "published": _view(published),
        "update": _view(updated["FunctionSummary"]),
        "development": _view(dev),
        "live": _view(live),
    }
    want = {
        "created": ("DEVELOPMENT", "UNPUBLISHED"),
        "published": ("DEVELOPMENT", "UNASSOCIATED"),
        "update": ("DEVELOPMENT", "UNASSOCIATED"),
        "development": ("DEVELOPMENT", "UNASSOCIATED"),
        "live": ("LIVE", "UNASSOCIATED"),
    }
    assert seen == want, f"(Stage, Status) per read was {seen!r}, expected {want!r}"
    assert dev_etag != published_etag, "the DEVELOPMENT ETag did not change with the update"

    live_code = cf.get_function(Name=name, Stage="LIVE")["FunctionCode"].read()
    assert live_code == _FIRST, f"LIVE serves {live_code!r}, not the published code"
    dev_code = cf.get_function(Name=name, Stage="DEVELOPMENT")["FunctionCode"].read()
    assert dev_code == _SECOND, f"DEVELOPMENT holds {dev_code!r}, not the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
