"""resource-naming-unknown-component-adds-it-to-draft."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-naming-unknown-component-adds-it-to-draft"
GROUP = "app-components"
SERVICES = ["resiliencehub"]

_DRAFT_BUSY = "AppVersionModel is currently being modified"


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


def _when_draft_free(call, attempts: int = 10):
    """Run ``call``, waiting out the draft's own edit lock; any other refusal is re-raised."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or _DRAFT_BUSY not in err.get("Message", ""):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _remove_app(rh, app_arn: str, budget_s: float) -> None:
    """Force-delete the app and read it until it is gone, so nothing it references goes first."""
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
            raise AssertionError(f"the app was still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _component_names(rh, app_arn: str) -> dict[str, dict]:
    """Every component of the draft, by name, read across all pages."""
    found: dict[str, dict] = {}
    token = None
    while True:
        kw = {"appArn": app_arn, "appVersion": "draft"}
        if token:
            kw["nextToken"] = token
        page = rh.list_app_version_app_components(**kw)
        for comp in page.get("appComponents", []):
            found[comp["name"]] = comp
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A resource added under a component name the draft does not hold creates that component:
    the draft then lists it, it reads back by its id, and it holds the resource that named it.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rhcomp-").lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhcomp-app-"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda a=app_arn: _remove_app(rh, a, 50.0))
    assert re.fullmatch(
        rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/[0-9a-f-]{{36}}", app_arn
    ), f"CreateApp answered an app ARN of an unexpected form: {app_arn!r}"

    component = ctx.unique_name("sim2real-store-")
    before = _component_names(rh, app_arn)
    assert component not in before, (
        f"a fresh app's draft already lists component {component!r}: {sorted(before)!r}"
    )

    resource = ctx.unique_name("sim2real-res-")
    added = _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn,
        resourceName=resource,
        logicalResourceId={"identifier": bucket},
        physicalResourceId=bucket,
        resourceType="AWS::S3::Bucket",
        appComponents=[component],
        awsRegion=ctx.region,
        awsAccountId=ctx.account,
    ))
    assert added["appVersion"] == "draft", (
        f"adding a resource edited app version {added['appVersion']!r}, expected 'draft'"
    )
    named = sorted(c["name"] for c in added["physicalResource"].get("appComponents", []))
    assert named == [component], (
        f"the added resource belongs to components {named!r}, expected only {component!r}"
    )

    after = _component_names(rh, app_arn)
    assert component in after, (
        f"the draft lists components {sorted(after)!r} after a resource named {component!r}; "
        "the named component was not created"
    )
    listed = after[component]
    assert listed["type"] == "AWS::ResilienceHub::StorageAppComponent", (
        f"the created component has type {listed['type']!r}, expected the storage component type "
        "an S3 bucket belongs to"
    )
    assert listed["id"] == component, (
        f"the created component lists id {listed['id']!r}, expected its name {component!r}"
    )
    described = rh.describe_app_version_app_component(
        appArn=app_arn, appVersion="draft", id=listed["id"]
    )["appComponent"]
    assert (described["name"], described["type"]) == (component, listed["type"]), (
        f"the component read back by id as {described['name']!r}/{described['type']!r}, "
        f"expected {component!r}/{listed['type']!r}"
    )

    held = rh.describe_app_version_resource(
        appArn=app_arn, appVersion="draft", resourceName=resource
    )["physicalResource"]
    held_in = sorted(c["name"] for c in held.get("appComponents", []))
    assert held_in == [component], (
        f"the draft reads the resource in components {held_in!r}, expected only {component!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
