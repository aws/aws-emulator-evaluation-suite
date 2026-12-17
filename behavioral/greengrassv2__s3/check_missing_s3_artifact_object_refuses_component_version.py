"""missing-s3-artifact-object-refuses-component-version."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "missing-s3-artifact-object-refuses-component-version"
GROUP = "component-artifacts"
SERVICES = ["greengrassv2", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _recipe(name: str, uri: str) -> bytes:
    return json.dumps({
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": "2.0.0",
        "ComponentPublisher": "sim2real",
        "Manifests": [{
            "Platform": {"os": "linux"},
            "Lifecycle": {"Run": "cat {artifacts:path}/tool.sh"},
            "Artifacts": [{"Uri": uri}],
        }],
    }).encode("utf-8")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _versions(gg, arn: str) -> list:
    try:
        return [v["componentVersion"] for v in gg.list_component_versions(arn=arn)["componentVersions"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _make_bucket(s3, bucket: str, region: str) -> None:
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A recipe whose S3 artifact object does not exist is refused and creates no version;
    the identical recipe is accepted once the object is written to that key.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/troubleshooting.html
    """
    gg = ctx.client("greengrassv2")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-ggmiss-").lower()
    _make_bucket(s3, bucket, ctx.region)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    key = "bin/tool.sh"
    uri = f"s3://{bucket}/{key}"
    name = ctx.unique_name("sim2real-xsvc-ggmissing-")
    recipe = _recipe(name, uri)
    component_arn = f"arn:{partition}:greengrass:{ctx.region}:{ctx.account}:components:{name}"
    version_arn = f"{component_arn}:versions:2.0.0"
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=version_arn), "ResourceNotFoundException"))

    code, message = _refusal(lambda: gg.create_component_version(inlineRecipe=recipe))
    assert code == "ValidationException", f"missing artifact object gave {code!r}: {message!r}"
    expected = (
        "Invalid Input: Encountered validation error(s) when validating the provided recipe: "
        f"{{{uri} = Specified artifact resource cannot be accessed}}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    assert _versions(gg, component_arn) == [], (
        f"the refused recipe left versions {_versions(gg, component_arn)!r}"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=f"#!/bin/sh\necho {name}\n".encode("utf-8"))
    created = gg.create_component_version(inlineRecipe=recipe)
    pattern = (
        rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":components:{re.escape(name)}:versions:2\.0\.0"
    )
    assert re.fullmatch(pattern, created["arn"]), f"accepted version ARN was {created['arn']!r}"
    assert created["arn"] == version_arn, (
        f"accepted version ARN {created['arn']!r} is not in the caller's partition"
    )
    listed = _versions(gg, component_arn)
    assert listed == ["2.0.0"], f"ListComponentVersions after the accepted create gave {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
