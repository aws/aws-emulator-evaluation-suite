"""update-app-version-resource-reports-moved-physical-resource."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-app-version-resource-reports-moved-physical-resource"
GROUP = "app-resources"
SERVICES = ["resiliencehub"]

_EDIT_LOCK = "AppVersionModel is currently being modified"
_STORAGE = "AWS::ResilienceHub::StorageAppComponent"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _unlocked(call, attempts: int = 10):
    """Call ``call`` once the draft is not mid-edit; every other refusal propagates."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or _EDIT_LOCK not in err.get("Message", ""):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _drop_app(rh, app_arn: str, budget_s: float) -> None:
    """Delete the app with its contents and wait until a read no longer finds it."""
    try:
        rh.delete_app(appArn=app_arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rh.describe_app(appArn=app_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the app still reads {budget_s:.0f}s after DeleteApp")
        time.sleep(2)


def _shape(res: dict) -> tuple:
    """The identifying fields of a physicalResource, components as a sorted name list."""
    return (
        res.get("resourceName"),
        res.get("logicalResourceId", {}).get("identifier"),
        res.get("physicalResourceId", {}).get("identifier"),
        res.get("resourceType"),
        sorted(c["name"] for c in res.get("appComponents", [])),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAppVersionResource answers with the updated physicalResource (name, logical and
    physical ids, type and its new components), and the draft reads the resource back the same.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rhupd-").lower()
    args = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhupd-app-"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda a=app_arn: _drop_app(rh, a, 50.0))
    assert re.fullmatch(
        rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}", app_arn
    ), f"CreateApp answered an app ARN of an unexpected form: {app_arn!r}"

    first = ctx.unique_name("sim2real-first-")
    second = ctx.unique_name("sim2real-second-")
    for name in (first, second):
        _unlocked(lambda n=name: rh.create_app_version_app_component(
            appArn=app_arn, name=n, type=_STORAGE
        ))

    resource = ctx.unique_name("sim2real-res-")
    _unlocked(lambda: rh.create_app_version_resource(
        appArn=app_arn,
        resourceName=resource,
        logicalResourceId={"identifier": bucket},
        physicalResourceId=bucket,
        resourceType="AWS::S3::Bucket",
        appComponents=[first],
    ))

    updated = _unlocked(lambda: rh.update_app_version_resource(
        appArn=app_arn, resourceName=resource, appComponents=[second]
    ))
    assert updated["appArn"] == app_arn and updated["appVersion"] == "draft", (
        f"the update answered for app version {updated.get('appVersion')!r}, expected 'draft' of "
        "the app it named"
    )
    expected = (resource, bucket, bucket, "AWS::S3::Bucket", [second])
    got = _shape(updated["physicalResource"])
    assert got == expected, (
        "the update's physicalResource (name, logical id, physical id, type, components) is "
        f"{got!r}, expected {expected!r}"
    )

    read = rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=resource
    )["physicalResource"]
    assert _shape(read) == expected, (
        f"the draft reads the updated resource as {_shape(read)!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
