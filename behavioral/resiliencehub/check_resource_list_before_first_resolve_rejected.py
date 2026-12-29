"""resource-list-before-first-resolve-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-list-before-first-resolve-rejected"
GROUP = "app-resources"
SERVICES = ["resiliencehub"]

_BUSY = "currently being modified"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeded or the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _when_draft_free(fn, attempts: int = 10):
    """Call fn, waiting out the ConflictException a draft answers while its last edit settles."""
    delay = 1.0
    for _ in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") != "ConflictException" or _BUSY not in err.get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the draft stayed busy through {attempts} attempts")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn raises; a call that succeeds is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _resolve(ctx, rh, app_arn: str) -> str:
    """Start a resolution of the draft and wait for it to end in Success; return its id."""
    rid = _when_draft_free(
        lambda: rh.resolve_app_version_resources(appArn=app_arn, appVersion="draft")
    )["resolutionId"]
    assert isinstance(rid, str) and 1 <= len(rid) <= 255 and rid.strip() == rid != "", (
        f"ResolveAppVersionResources answered a resolutionId of {type(rid).__name__} length "
        f"{len(rid) if isinstance(rid, str) else '-'}, outside the documented 1 to 255 characters"
    )
    status = None
    while (ctx.time_left() or 900.0) > 30:
        status = rh.describe_app_version_resources_resolution_status(
            appArn=app_arn, appVersion="draft", resolutionId=rid)["status"]
        if status in ("Success", "Failed"):
            break
        time.sleep(2)
    assert status == "Success", f"the resolution ended {status!r}, expected Success"
    return rid


def _listed(rh, app_arn: str) -> tuple[str, dict[str, str]]:
    """(resolutionId, resourceName -> physical identifier) of the draft's latest resolution."""
    found, token, rid = {}, None, ""
    while True:
        kw = {"appArn": app_arn, "appVersion": "draft"}
        if token:
            kw["nextToken"] = token
        page = rh.list_app_version_resources(**kw)
        rid = page["resolutionId"]
        found.update({r["resourceName"]: r["physicalResourceId"]["identifier"]
                      for r in page["physicalResources"]})
        token = page.get("nextToken")
        if not token:
            return rid, found


def _bucket(ctx, s3, label: str) -> str:
    name = ctx.unique_name(f"sim2real-rh-resolve-{label}-")
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    return name


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A draft's resources are refused with ConflictException until ResolveAppVersionResources
    first runs; a later change to a mapping's physical resource stays out of the listing until
    the draft is resolved again, which then lists the new identifier under a new resolution id.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    app_arn = rh.create_app(name=ctx.unique_name("sim2real-rh-resolve-"),
                            tags={"sim2real": CHECK})["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    app_form = rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/{_UUID}"
    assert re.fullmatch(app_form, app_arn), (
        f"CreateApp answered an appArn of length {len(app_arn)} outside the form app/<uuid> "
        "under this Region and account"
    )
    first = _bucket(ctx, s3, "one")
    second = _bucket(ctx, s3, "two")

    _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["store"], resourceType="AWS::S3::Bucket",
        logicalResourceId={"identifier": "data"}, physicalResourceId=first, resourceName="data",
        awsRegion=ctx.region, awsAccountId=ctx.account))

    got = _refusal(lambda: rh.list_app_version_resources(appArn=app_arn, appVersion="draft"))
    assert got == (
        "ConflictException",
        "Resources were never resolved. Use the ResolveAppVersionResources API to resolve "
        "resources first.",
    ), f"listing a never-resolved draft answered {got!r}"

    rid_one = _resolve(ctx, rh, app_arn)
    seen_rid, seen = _listed(rh, app_arn)
    assert (seen_rid, seen) == (rid_one, {"data": first}), (
        f"after the first resolution the draft lists {seen!r} under a resolution id that "
        f"{'matches' if seen_rid == rid_one else 'differs from'} the one just run"
    )

    moved = _when_draft_free(lambda: rh.update_app_version_resource(
        appArn=app_arn, resourceName="data", physicalResourceId=second,
        awsRegion=ctx.region, awsAccountId=ctx.account))["physicalResource"]
    assert moved["physicalResourceId"]["identifier"] == second, (
        f"the update answered physical identifier {moved['physicalResourceId']!r}"
    )

    stale_rid, stale = _listed(rh, app_arn)
    assert (stale_rid, stale) == (rid_one, {"data": first}), (
        f"before a new resolution the draft lists {stale!r}; expected the first resolution's "
        "mapping, unchanged by the update"
    )

    rid_two = _resolve(ctx, rh, app_arn)
    assert rid_two != rid_one, "a second resolution reused the first resolution's id"
    now_rid, now = _listed(rh, app_arn)
    assert (now_rid, now) == (rid_two, {"data": second}), (
        f"after resolving again the draft lists {now!r}; expected the updated bucket under the "
        "new resolution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
