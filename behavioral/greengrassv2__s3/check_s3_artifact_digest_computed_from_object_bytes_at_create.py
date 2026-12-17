"""s3-artifact-digest-computed-from-object-bytes-at-create."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-artifact-digest-computed-from-object-bytes-at-create"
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


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _recipe(name: str, version: str, uri: str, claimed_digest: str | None) -> bytes:
    artifact = {"Uri": uri}
    if claimed_digest is not None:
        artifact["Digest"] = claimed_digest
        artifact["Algorithm"] = "SHA-256"
    return json.dumps({
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": version,
        "ComponentPublisher": "sim2real",
        "Manifests": [{
            "Platform": {"os": "linux"},
            "Lifecycle": {"Run": "cat {artifacts:path}/payload.txt"},
            "Artifacts": [artifact],
        }],
    }).encode("utf-8")


def _settled_state(gg, arn: str) -> str:
    """The component version's state once it leaves REQUESTED/INITIATED, polled for up to 90 s."""
    deadline = time.monotonic() + 90.0
    while True:
        state = gg.describe_component(arn=arn)["status"]["componentState"]
        if state in ("DEPLOYABLE", "FAILED") or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _stored_artifact(gg, arn: str) -> dict:
    recipe = json.loads(gg.get_component(arn=arn, recipeOutputFormat="JSON")["recipe"])
    return recipe["Manifests"][0]["Artifacts"][0]


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _version_arn_pattern(ctx, name: str, version: str) -> str:
    return (
        rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":components:{re.escape(name)}:versions:{re.escape(version)}"
    )


def _make_bucket(s3, bucket: str, region: str) -> None:
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a component version hashes its S3 artifact's bytes into the stored recipe's Digest,
    replacing a caller-supplied digest, and a later version over rewritten bytes leaves it frozen.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/component-recipe-reference.html
    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/code-integrity.html
    """
    gg = ctx.client("greengrassv2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-ggart-").lower()
    _make_bucket(s3, bucket, ctx.region)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))

    key = "payload.txt"
    uri = f"s3://{bucket}/{key}"
    first_bytes = f"first payload {ctx.unique_name('p-')}\n".encode("utf-8")
    second_bytes = f"second, longer payload {ctx.unique_name('q-')}\n".encode("utf-8")
    s3.put_object(Bucket=bucket, Key=key, Body=first_bytes)

    name = ctx.unique_name("sim2real-xsvc-ggdigest-")
    bogus = _sha256_b64(b"bytes that are not the artifact")
    v1_arn = gg.create_component_version(inlineRecipe=_recipe(name, "1.0.0", uri, bogus))["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=v1_arn), "ResourceNotFoundException"))
    assert re.fullmatch(_version_arn_pattern(ctx, name, "1.0.0"), v1_arn), (
        f"version 1.0.0 ARN {v1_arn!r} does not name the component version in this Region and account"
    )
    state = _settled_state(gg, v1_arn)
    assert state == "DEPLOYABLE", f"version 1.0.0 settled in {state!r}, expected 'DEPLOYABLE'"

    v1_artifact = _stored_artifact(gg, v1_arn)
    assert v1_artifact.get("Uri") == uri, f"stored artifact Uri was {v1_artifact.get('Uri')!r}"
    assert v1_artifact.get("Algorithm") == "SHA-256", (
        f"stored artifact Algorithm was {v1_artifact.get('Algorithm')!r}, expected 'SHA-256'"
    )
    assert v1_artifact.get("Digest") == _sha256_b64(first_bytes), (
        f"stored Digest {v1_artifact.get('Digest')!r} is not the SHA-256 of the object's bytes "
        f"{_sha256_b64(first_bytes)!r} (caller-supplied {bogus!r})"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=second_bytes)
    v2_arn = gg.create_component_version(inlineRecipe=_recipe(name, "1.0.1", uri, None))["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=v2_arn), "ResourceNotFoundException"))
    assert re.fullmatch(_version_arn_pattern(ctx, name, "1.0.1"), v2_arn), (
        f"version 1.0.1 ARN {v2_arn!r} does not name the component version in this Region and account"
    )
    state = _settled_state(gg, v2_arn)
    assert state == "DEPLOYABLE", f"version 1.0.1 settled in {state!r}, expected 'DEPLOYABLE'"

    v2_digest = _stored_artifact(gg, v2_arn).get("Digest")
    assert v2_digest == _sha256_b64(second_bytes), (
        f"version 1.0.1 Digest {v2_digest!r} is not the SHA-256 of the rewritten bytes "
        f"{_sha256_b64(second_bytes)!r}"
    )
    v1_again = _stored_artifact(gg, v1_arn).get("Digest")
    assert v1_again == _sha256_b64(first_bytes), (
        f"version 1.0.0 Digest moved to {v1_again!r} after the object was rewritten; "
        f"expected it to stay {_sha256_b64(first_bytes)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
