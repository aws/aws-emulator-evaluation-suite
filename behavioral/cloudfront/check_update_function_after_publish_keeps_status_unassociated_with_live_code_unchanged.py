"""update-function-after-publish-keeps-status-unassociated-with-live-code-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-after-publish-keeps-status-unassociated-with-live-code-unchanged"
GROUP = "state-machine"
SERVICES = ["cloudfront"]

_RUNTIME = "cloudfront-js-2.0"


def _code(label: str) -> bytes:
    return (
        "function handler(event) {\n"
        "  var req = event.request;\n"
        f"  req.headers['x-build'] = {{value: '{label}'}};\n"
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


def _drop_function(cf, name: str) -> None:
    cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])


def _status_stage(summary: dict) -> tuple:
    return summary["Status"], summary["FunctionMetadata"]["Stage"]


def _listed(cf, name: str, stage: str) -> list:
    """Stage of every ListFunctions entry for ``name`` at ``stage``, across pages."""
    hits, marker = [], None
    for _ in range(50):
        kwargs = {"Stage": stage, **({"Marker": marker} if marker else {})}
        page = cf.list_functions(**kwargs)["FunctionList"]
        hits.extend(i["FunctionMetadata"]["Stage"] for i in page.get("Items") or [] if i["Name"] == name)
        marker = page.get("NextMarker")
        if not marker:
            return hits
    raise AssertionError("ListFunctions kept returning NextMarker after 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a published function changes only DEVELOPMENT: both stages keep Status
    UNASSOCIATED, and LIVE keeps its published comment and code until the next publish.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/update-function.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-fnrepub-")

    created = cf.create_function(
        Name=name,
        FunctionConfig={"Comment": "first build", "Runtime": _RUNTIME},
        FunctionCode=_code("one"),
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_function(cf, name), "NoSuchFunctionExists"))

    published = cf.publish_function(Name=name, IfMatch=created["ETag"])
    assert _status_stage(published["FunctionSummary"]) == ("UNASSOCIATED", "LIVE"), (
        f"PublishFunction returned {_status_stage(published['FunctionSummary'])!r}"
    )

    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    updated = cf.update_function(
        Name=name, IfMatch=dev_etag,
        FunctionConfig={"Comment": "second build", "Runtime": _RUNTIME},
        FunctionCode=_code("two"),
    )
    assert _status_stage(updated["FunctionSummary"]) == ("UNASSOCIATED", "DEVELOPMENT"), (
        f"UpdateFunction on a published function returned "
        f"{_status_stage(updated['FunctionSummary'])!r}, expected ('UNASSOCIATED', 'DEVELOPMENT')"
    )

    dev = cf.describe_function(Name=name, Stage="DEVELOPMENT")["FunctionSummary"]
    live = cf.describe_function(Name=name, Stage="LIVE")["FunctionSummary"]
    assert _status_stage(dev) == ("UNASSOCIATED", "DEVELOPMENT"), (
        f"DEVELOPMENT describes as {_status_stage(dev)!r} after the update"
    )
    assert _status_stage(live) == ("UNASSOCIATED", "LIVE"), (
        f"LIVE describes as {_status_stage(live)!r} after a DEVELOPMENT-only update"
    )
    assert live["FunctionConfig"]["Comment"] == "first build", (
        f"LIVE took the unpublished comment: {live['FunctionConfig']['Comment']!r}"
    )
    live_code = cf.get_function(Name=name, Stage="LIVE")["FunctionCode"].read()
    assert live_code == _code("one"), f"LIVE serves {live_code!r}, not the published build"

    assert _listed(cf, name, "LIVE") == ["LIVE"], (
        f"ListFunctions(Stage=LIVE) shows {_listed(cf, name, 'LIVE')!r} for the function"
    )
    assert _listed(cf, name, "DEVELOPMENT") == ["DEVELOPMENT"], (
        f"ListFunctions(Stage=DEVELOPMENT) shows {_listed(cf, name, 'DEVELOPMENT')!r} for the function"
    )

    dev_etag = cf.describe_function(Name=name, Stage="DEVELOPMENT")["ETag"]
    republished = cf.publish_function(Name=name, IfMatch=dev_etag)
    assert _status_stage(republished["FunctionSummary"]) == ("UNASSOCIATED", "LIVE"), (
        f"the second PublishFunction returned {_status_stage(republished['FunctionSummary'])!r}"
    )
    live_code = cf.get_function(Name=name, Stage="LIVE")["FunctionCode"].read()
    assert live_code == _code("two"), f"after republishing LIVE serves {live_code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
