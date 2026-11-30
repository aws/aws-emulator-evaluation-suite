"""cfn-lambda-layer-version-tags-property-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-layer-version-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_KEY = "layer/content.zip"
_SETTLE_S = 420.0


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/shared_greeting.py", "def greet(who):\n    return f'hello {who}'\n")
    return buf.getvalue()


def _template(layer: str, bucket: str, *, tagged: bool) -> str:
    props = {
        "LayerName": layer,
        "Description": "shared greeting helper",
        "CompatibleRuntimes": ["python3.13"],
        "Content": {"S3Bucket": bucket, "S3Key": _KEY},
    }
    if tagged:
        props["Tags"] = [_TAG]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Shared": {"Type": "AWS::Lambda::LayerVersion", "Properties": props}},
    })


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AWS::Lambda::LayerVersion cannot be tagged at creation: a Tags property fails validation and no
    layer version is published, while the untagged twin publishes and is removed with its stack.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-lvt-src-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_layer_zip())

    plain_layer = ctx.unique_name("sim2real-lvt-ok-")
    tagged_layer = ctx.unique_name("sim2real-lvt-bad-")
    plain = _new_stack(ctx, cfn, ctx.unique_name("sim2real-lvt-okstk-"), _template(plain_layer, bucket, tagged=False))
    tagged = _new_stack(ctx, cfn, ctx.unique_name("sim2real-lvt-badstk-"), _template(tagged_layer, bucket, tagged=True))

    plain_end = _settled(ctx, cfn, plain)
    assert plain_end == "CREATE_COMPLETE", (
        f"the untagged layer stack ended {plain_end!r}; failures: {_failures(cfn, plain)!r}"
    )
    published = _versions(lam, plain_layer)
    assert [(v["Version"], v.get("CompatibleRuntimes")) for v in published] == [(1, ["python3.13"])], (
        f"the untagged layer lists versions {published!r}, expected only version 1 for python3.13"
    )

    tagged_end = _settled(ctx, cfn, tagged)
    assert tagged_end == "ROLLBACK_COMPLETE", f"the tagged layer stack ended {tagged_end!r}, expected ROLLBACK_COMPLETE"
    flagged = sorted({(e["LogicalResourceId"], e["ValidationPath"]) for e in _failures(cfn, tagged) if e.get("ValidationPath")})
    want = [("Shared", "/Resources/Shared/Properties/Tags")]
    assert flagged == want, f"validation flagged {flagged!r}, expected {want!r}"
    leaked = _versions(lam, tagged_layer)
    assert leaked == [], f"the rejected stack still published layer versions {leaked!r}"

    # The untagged twin's stack delete takes its layer version with it.
    cfn.delete_stack(StackName=plain)
    gone = _settled(ctx, cfn, plain)
    assert gone == "DELETE_COMPLETE", f"the untagged layer stack delete ended {gone!r}"
    got = _refused(lambda: lam.get_layer_version(LayerName=plain_layer, VersionNumber=1))
    expect = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert got == expect, f"GetLayerVersion after the stack delete answered {got!r}, expected {expect!r}"


def _versions(lam, layer: str) -> list:
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        out.extend(page["LayerVersions"])
    return out


def _new_stack(ctx, cfn, name: str, body: str) -> str:
    sid = cfn.create_stack(StackName=name, TemplateBody=body, Tags=[_TAG])["StackId"]
    ctx.on_cleanup(lambda sid=sid: _discard(ctx, cfn, sid))
    return sid


def _settled(ctx, cfn, sid: str) -> str:
    """First stack status outside *_IN_PROGRESS, within the check's remaining time."""
    rest = ctx.time_left()
    cap = _SETTLE_S if rest is None else max(5.0, min(_SETTLE_S, rest - 10.0))
    until = time.monotonic() + cap
    while True:
        status = cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > until:
            raise AssertionError(f"stack still {status!r} after {cap:.0f}s")
        time.sleep(3)


def _failures(cfn, sid: str) -> list:
    acc = []
    for page in cfn.get_paginator("describe_events").paginate(StackName=sid, Filters={"FailedEvents": True}):
        acc.extend({k: e.get(k) for k in ("EventType", "LogicalResourceId", "ValidationPath")}
                   for e in page["OperationEvents"])
    return acc


def _refused(call):
    try:
        res = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {res!r}")


def _discard(ctx, cfn, sid: str) -> None:
    if _settled(ctx, cfn, sid) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=sid)
    final = _settled(ctx, cfn, sid)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every object then the bucket; a missing bucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
