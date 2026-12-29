"""draft-resource-mapping-name-off-pattern-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "draft-resource-mapping-name-off-pattern-rejected"
GROUP = "resource-mappings"
SERVICES = ["resiliencehub"]

_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_\-]{1,59}$"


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


def _draft_mappings(rh, app_arn: str) -> list:
    mappings: list = []
    token = None
    while True:
        page = rh.list_app_version_resource_mappings(
            appArn=app_arn, appVersion="draft", **({"nextToken": token} if token else {})
        )
        mappings.extend(page["resourceMappings"])
        token = page.get("nextToken")
        if not token:
            return mappings


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A draft resource mapping whose resourceName holds a dot is refused by the name pattern
    and leaves the draft unmapped, while the same mapping named with an underscore is stored.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rhmap-").lower()
    bucket_args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    app_name = ctx.unique_name("sim2real-rhmap-app-")
    app_arn = rh.create_app(name=app_name, tags={"sim2real": CHECK})["app"]["appArn"]
    ctx.on_cleanup(_teardown(
        lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[a-z-]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}",
        app_arn,
    ), f"CreateApp returned an appArn of unexpected shape: {app_arn!r}"

    physical = {
        "identifier": bucket,
        "type": "Native",
        "awsRegion": ctx.region,
        "awsAccountId": ctx.account,
    }
    dotted = "sim2real.rh.store"
    underscored = "sim2real_rh_store"
    template = {
        "resources": [{
            "logicalResourceId": {"identifier": underscored},
            "type": "AWS::S3::Bucket",
            "name": underscored,
        }],
        "appComponents": [{
            "name": "sim2real-rh-storage",
            "type": "AWS::ResilienceHub::StorageAppComponent",
            "resourceNames": [underscored],
        }],
        "excludedResources": {"logicalResourceIds": []},
        "version": 2.0,
    }
    put = rh.put_draft_app_version_template(appArn=app_arn, appTemplateBody=json.dumps(template))
    assert put["appVersion"] == "draft", (
        f"PutDraftAppVersionTemplate wrote version {put['appVersion']!r}, expected 'draft'"
    )

    got = _refusal(lambda: rh.add_draft_app_version_resource_mappings(
        appArn=app_arn,
        resourceMappings=[{
            "mappingType": "Resource", "resourceName": dotted, "physicalResourceId": physical,
        }],
    ))
    want = (
        "ValidationException",
        f'[ECMA 262 regex "{_NAME_PATTERN}" does not match input string "{dotted}"]',
    )
    assert got == want, f"a dotted resourceName was answered {got!r}, expected {want!r}"

    refused_view = _draft_mappings(rh, app_arn)
    assert refused_view == [], (
        f"the refused mapping left the draft holding mappings {refused_view!r}, expected none"
    )

    added = rh.add_draft_app_version_resource_mappings(
        appArn=app_arn,
        resourceMappings=[{
            "mappingType": "Resource", "resourceName": underscored, "physicalResourceId": physical,
        }],
    )
    assert added["appVersion"] == "draft", (
        f"the accepted mapping was written to version {added['appVersion']!r}, expected 'draft'"
    )
    echoed = [m.get("resourceName") for m in added["resourceMappings"]]
    assert echoed == [underscored], (
        f"the accepted call echoed resource names {echoed!r}, expected [{underscored!r}]"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    stored: list = []
    while True:
        stored = _draft_mappings(rh, app_arn)
        if stored or time.monotonic() >= deadline:
            break
        time.sleep(2)
    names = sorted(m.get("resourceName") for m in stored)
    assert names == [underscored], (
        f"after the accepted call the draft lists mapping names {names!r}, expected "
        f"[{underscored!r}] and never the refused {dotted!r}"
    )
    stored_id = stored[0]["physicalResourceId"]
    assert stored_id.get("identifier") == bucket and stored_id.get("type") == "Native", (
        f"the stored mapping points at {stored_id!r}, expected the Native identifier of the "
        "check's bucket"
    )
    assert stored[0]["mappingType"] == "Resource", (
        f"the stored mapping has mappingType {stored[0]['mappingType']!r}, expected 'Resource'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
