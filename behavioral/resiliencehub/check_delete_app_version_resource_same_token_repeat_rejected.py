"""delete-app-version-resource-same-token-repeat-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-app-version-resource-same-token-repeat-rejected"
GROUP = "idempotency"
SERVICES = ["resiliencehub"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    args = {"Bucket": name}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    return name


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteAppVersionResource repeated with its first call's clientToken is not replayed: it is
    refused as not found, like a fresh token, and the app's other resource stays mapped.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    first_bucket = _bucket(ctx, s3, "sim2real-rhidem-a-")
    second_bucket = _bucket(ctx, s3, "sim2real-rhidem-b-")

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhidem-app-"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(_teardown(
        lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[a-z-]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}",
        app_arn,
    ), f"CreateApp returned an appArn of unexpected shape: {app_arn!r}"

    component = "sim2real-rhidem-storage"
    rh.create_app_version_app_component(
        appArn=app_arn, name=component, type="AWS::ResilienceHub::StorageAppComponent"
    )
    doomed, kept = "sim2real-rhidem-doomed", "sim2real-rhidem-kept"
    for resource_name, bucket in ((doomed, first_bucket), (kept, second_bucket)):
        rh.create_app_version_resource(
            appArn=app_arn,
            resourceName=resource_name,
            logicalResourceId={"identifier": bucket},
            physicalResourceId=bucket,
            resourceType="AWS::S3::Bucket",
            appComponents=[component],
        )

    token = ctx.unique_name("del-")
    first = _body(rh.delete_app_version_resource(
        appArn=app_arn, resourceName=doomed, clientToken=token
    ))
    assert first["appVersion"] == "draft", (
        f"the delete touched version {first['appVersion']!r}, expected 'draft'"
    )
    assert first["physicalResource"]["resourceName"] == doomed, (
        f"the delete reported resource {first['physicalResource'].get('resourceName')!r}, "
        f"expected {doomed!r}"
    )

    missing = ("ResourceNotFoundException", "Resource not found in application")
    replay = _refusal(lambda: rh.delete_app_version_resource(
        appArn=app_arn, resourceName=doomed, clientToken=token
    ))
    assert replay == missing, f"the same-token repeat gave {replay!r}, expected {missing!r}"

    gone = _refusal(lambda: rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=doomed
    ))
    assert gone == missing, f"reading the deleted resource gave {gone!r}, expected {missing!r}"

    still = rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=kept
    )["physicalResource"]
    assert still["resourceName"] == kept and still["physicalResourceId"]["identifier"] == (
        second_bucket
    ), f"the untouched resource now reads {still!r}, expected {kept!r} on its own bucket"

    fresh = _refusal(lambda: rh.delete_app_version_resource(
        appArn=app_arn, resourceName=doomed, clientToken=ctx.unique_name("del-")
    ))
    assert fresh == missing, (
        f"a fresh-token delete of the gone resource gave {fresh!r}, expected {missing!r}"
    )

    dropped = _body(rh.delete_app_version_resource(
        appArn=app_arn, resourceName=kept, clientToken=ctx.unique_name("del-")
    ))
    assert dropped["physicalResource"]["resourceName"] == kept, (
        f"deleting the remaining resource reported {dropped['physicalResource']!r}, "
        f"expected {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
