"""arn-identified-resource-reports-arn-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "arn-identified-resource-reports-arn-type"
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


def _resolved(ctx, rh, app_arn: str) -> list[dict]:
    """Resolve the draft, wait for Success, and return every resource of that resolution."""
    rid = _when_draft_free(
        lambda: rh.resolve_app_version_resources(appArn=app_arn, appVersion="draft")
    )["resolutionId"]
    assert isinstance(rid, str) and rid != "" and len(rid) <= 255, (
        f"ResolveAppVersionResources returned a resolutionId of {type(rid).__name__} length "
        f"{len(rid) if isinstance(rid, str) else '-'}, not a string of 1 to 255 characters"
    )
    status = None
    while (ctx.time_left() or 900.0) > 30:
        status = rh.describe_app_version_resources_resolution_status(
            appArn=app_arn, appVersion="draft", resolutionId=rid)["status"]
        if status in ("Success", "Failed"):
            break
        time.sleep(2)
    assert status == "Success", f"the resolution ended {status!r}, expected Success"
    found, token = [], None
    while True:
        kw = {"appArn": app_arn, "appVersion": "draft", "resolutionId": rid}
        if token:
            kw["nextToken"] = token
        page = rh.list_app_version_resources(**kw)
        found.extend(page["physicalResources"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A resource added by its ARN is typed Arn, with no account or Region, while a bucket added by
    name is typed Native; an ARN-only resource type is refused with ValidationException when it is
    named by anything but an ARN, and only the two accepted mappings resolve.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    labels = {"sim2real": CHECK}

    app_arn = rh.create_app(name=ctx.unique_name("sim2real-rh-idtype-"), tags=labels)["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    scope = f"{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"arn:[^:]+:resiliencehub:{scope}:app/{_UUID}", app_arn), (
        f"CreateApp answered an appArn of length {len(app_arn)} outside the form app/<uuid> "
        "under this Region and account"
    )

    topic_name = ctx.unique_name("sim2real-rh-idtype-t-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{scope}:{re.escape(topic_name)}", topic_arn), (
        "CreateTopic answered a TopicArn that is not this Region and account's ARN for the name sent"
    )

    bucket = ctx.unique_name("sim2real-rh-idtype-b-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    by_arn = _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["notify"], resourceType="AWS::SNS::Topic",
        logicalResourceId={"identifier": "alerts"}, physicalResourceId=topic_arn,
        resourceName="alerts"))["physicalResource"]["physicalResourceId"]
    assert by_arn == {"identifier": topic_arn, "type": "Arn"}, (
        f"a topic added by its ARN came back as {by_arn!r}, expected type Arn and no account or Region"
    )

    native = _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["store"], resourceType="AWS::S3::Bucket",
        logicalResourceId={"identifier": "data"}, physicalResourceId=bucket, resourceName="data",
        awsRegion=ctx.region, awsAccountId=ctx.account))["physicalResource"]["physicalResourceId"]
    assert native == {"identifier": bucket, "type": "Native", "awsRegion": ctx.region,
                      "awsAccountId": ctx.account}, (
        f"a bucket added by name came back as {native!r}, expected type Native in this account"
    )

    read = rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", physicalResourceId=topic_arn)["physicalResource"]
    assert read["physicalResourceId"] == by_arn and read["resourceType"] == "AWS::SNS::Topic", (
        f"DescribeAppVersionResource by ARN read {read['physicalResourceId']!r} "
        f"as {read['resourceType']!r}"
    )

    bogus = ctx.unique_name("not-an-arn-")
    got = _refusal(lambda: _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["notify"], resourceType="AWS::SNS::Topic",
        logicalResourceId={"identifier": "byname"}, physicalResourceId=bogus,
        resourceName="byname")))
    assert got == (
        "ValidationException",
        "Invalid resource identifier. Expected arn but received native. "
        f"resource type: AWS::SNS::Topic, nativeIdentifier: {bogus}",
    ), f"an SNS topic named by a non-ARN identifier answered {got!r}"

    with_account = _refusal(lambda: _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["notify"], resourceType="AWS::SNS::Topic",
        logicalResourceId={"identifier": "scoped"}, physicalResourceId=topic_arn,
        resourceName="scoped", awsAccountId=ctx.account)))
    assert with_account == (
        "ValidationException", "Property: accountId is not supported for resource identifier type: Arn"
    ), f"an ARN-typed resource carrying awsAccountId answered {with_account!r}"

    resolved = _resolved(ctx, rh, app_arn)
    by_name = {r["resourceName"]: r["physicalResourceId"] for r in resolved}
    assert by_name == {"alerts": by_arn, "data": native}, (
        f"the resolved draft maps {sorted(by_name)!r} to {list(by_name.values())!r}; expected only "
        "the two accepted resources, each with the identifier type it was added under"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
