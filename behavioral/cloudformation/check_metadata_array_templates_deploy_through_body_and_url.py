"""metadata-array-templates-deploy-through-body-and-url."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-array-templates-deploy-through-body-and-url"
GROUP = "cloudformation"
SERVICES = ["cloudformation"]

_BODY_NODES = 24_000
_URL_NODES = 200_000
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget_s(ctx, cap, floor=60.0):
    """A wait bound: ``cap`` seconds, cut to what the runner leaves, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _template(nodes):
    """One wait-condition handle whose Metadata holds an array of ``nodes`` zeros."""
    return {"Resources": {"Handle": {
        "Type": "AWS::CloudFormation::WaitConditionHandle",
        "Metadata": {"Values": [0] * nodes},
    }}}


def _settle(cf, stack_id, budget_s):
    """Poll DescribeStacks by id until a settled status; return it."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _delete_stack(ctx, cf, stack_id):
    """Delete by StackId and wait for DELETE_COMPLETE; anything else raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    _settle(cf, stack_id, _budget_s(ctx, 300.0, floor=30.0))
    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id, _budget_s(ctx, 300.0, floor=30.0))
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _make_bucket(ctx, s3, name):
    """Create the check's own bucket; cleanup empties it and deletes it."""
    kw = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kw)

    def _drop():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": name}]})


def _create(ctx, cf, name, **source):
    """CreateStack tagged with its own name; its delete is registered before the call."""
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _delete_stack(ctx, cf, made["id"]))
    made["id"] = cf.create_stack(StackName=name, Tags=[{"Key": "sim2real", "Value": name}],
                                 **source)["StackId"]
    assert made["id"].startswith("arn:") and f":stack/{name}/" in made["id"], (
        f"StackId {made['id']!r} is not a stack ARN for {name!r}")
    return made["id"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A 24,000-element Metadata array in TemplateBody and a 200,000-element one by TemplateURL.

    Both validate and reach CREATE_COMPLETE, and the handle's Metadata and the stored template
    read back element for element.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    body_tpl, url_tpl = _template(_BODY_NODES), _template(_URL_NODES)
    body = json.dumps(body_tpl, separators=(",", ":"))
    url_body = json.dumps(url_tpl, separators=(",", ":"))
    assert len(body.encode()) < 51_200 < len(url_body.encode()) < 1_000_000, (
        f"template sizes {len(body.encode())} and {len(url_body.encode())} bytes")

    bucket = ctx.unique_name("sim2real-cfnnodes-")
    _make_bucket(ctx, s3, bucket)
    s3.put_object(Bucket=bucket, Key="nodes.json", Body=url_body.encode())
    url = ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/nodes.json",
                            bucket, "nodes.json")

    for label, source in (("body", {"TemplateBody": body}), ("url", {"TemplateURL": url})):
        out = cf.validate_template(**source)
        assert out.get("Parameters") == [] and "Description" not in out, (
            f"ValidateTemplate ({label}) answered {out!r}")

    by_body = _create(ctx, cf, ctx.unique_name("sim2real-cfnnodes-body-"), TemplateBody=body)
    by_url = _create(ctx, cf, ctx.unique_name("sim2real-cfnnodes-url-"), TemplateURL=url)
    for stack_id, tpl in ((by_body, body_tpl), (by_url, url_tpl)):
        status = _settle(cf, stack_id, _budget_s(ctx, 300.0))
        assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
        detail = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Handle")
        res = detail["StackResourceDetail"]
        assert res["ResourceType"] == "AWS::CloudFormation::WaitConditionHandle", (
            f"resource type {res['ResourceType']!r}")
        meta = json.loads(res.get("Metadata") or "null")
        nodes = len(tpl["Resources"]["Handle"]["Metadata"]["Values"])
        # DescribeStackResource returns Metadata scalars as JSON strings.
        assert meta == {"Values": ["0"] * nodes}, (
            f"Metadata of {nodes} zeros read back as {sorted((meta or {}).keys())!r}: "
            f"{sorted({json.dumps(v) for v in (meta or {}).get('Values', [])})[:5]!r}")
        stored = cf.get_template(StackName=stack_id, TemplateStage="Original")["TemplateBody"]
        stored = json.loads(stored) if isinstance(stored, str) else stored
        assert stored == tpl, f"stored template differs; {len(json.dumps(stored))} chars"

    for stack_id in (by_body, by_url):
        _delete_stack(ctx, cf, stack_id)
        gone = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        assert gone == "DELETE_COMPLETE", f"deleted stack reads {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
