"""update-of-resource-absent-from-draft-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-of-resource-absent-from-draft-rejected"
GROUP = "app-resources"
SERVICES = ["resiliencehub"]

_BUSY = "AppVersionModel is currently being modified"
_STORAGE = "AWS::ResilienceHub::StorageAppComponent"
_NOT_HELD = "Resource not found in application"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _past_lock(call, attempts: int = 10):
    """Retry ``call`` only while the draft is held by its own in-flight edit."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or _BUSY not in err.get("Message", ""):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _gone_app(rh, app_arn: str, budget_s: float) -> None:
    """Force-delete the app, then read it until it is not found."""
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
            raise AssertionError(f"the app is still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _components_of(rh, app_arn: str, resource: str) -> list[str]:
    """The component names the draft holds ``resource`` in."""
    res = rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=resource
    )["physicalResource"]
    return sorted(c["name"] for c in res.get("appComponents", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAppVersionResource naming a resource the draft does not hold is refused with
    ResourceNotFoundException and changes nothing, while the same update of a held resource lands.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rhghost-").lower()
    req = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhghost-app-"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda a=app_arn: _gone_app(rh, a, 50.0))
    assert re.fullmatch(
        rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}", app_arn
    ), f"CreateApp answered an app ARN of an unexpected form: {app_arn!r}"

    home = ctx.unique_name("sim2real-home-")
    target = ctx.unique_name("sim2real-target-")
    for name in (home, target):
        _past_lock(lambda n=name: rh.create_app_version_app_component(
            appArn=app_arn, name=n, type=_STORAGE
        ))
    held = ctx.unique_name("sim2real-held-")
    _past_lock(lambda: rh.create_app_version_resource(
        appArn=app_arn,
        resourceName=held,
        logicalResourceId={"identifier": bucket},
        physicalResourceId=bucket,
        resourceType="AWS::S3::Bucket",
        appComponents=[home],
    ))

    ghost = ctx.unique_name("sim2real-never-added-")
    code, message = _refusal(lambda: _past_lock(lambda: rh.update_app_version_resource(
        appArn=app_arn, resourceName=ghost, appComponents=[target]
    )))
    assert (code, message) == ("ResourceNotFoundException", _NOT_HELD), (
        f"updating resource {ghost!r}, which the draft never held, was refused with "
        f"{code!r}: {message!r}"
    )

    missing = _refusal(lambda: rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=ghost
    ))
    assert missing == ("ResourceNotFoundException", _NOT_HELD), (
        f"after the refused update the draft answers a read of {ghost!r} with {missing!r}, "
        "expected it still not found"
    )
    assert _components_of(rh, app_arn, held) == [home], (
        "the refused update moved the held resource out of its component"
    )

    _past_lock(lambda: rh.update_app_version_resource(
        appArn=app_arn, resourceName=held, appComponents=[target]
    ))
    moved = _components_of(rh, app_arn, held)
    assert moved == [target], (
        f"the same update of a held resource left it in components {moved!r}, "
        f"expected {[target]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
