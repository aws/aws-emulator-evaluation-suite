"""thing-registration-task-counts-and-reports-an-invalid-line-beside-a-valid-one."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-registration-task-counts-and-reports-an-invalid-line-beside-a-valid-one"
GROUP = "bulk-provisioning"
SERVICES = ["iot"]

# What StartThingRegistrationTask answers while a fresh role's trust and grants propagate.
_PROPAGATING = (
    "Cannot assume provided role",
    "S3 file not accessible using provided role: InvalidAccessKeyId",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(iot, task_id: str, budget_s: float) -> dict:
    """DescribeThingRegistrationTask once the task has left InProgress."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = iot.describe_thing_registration_task(taskId=task_id)
        if desc["status"] in ("Completed", "Failed", "Cancelled"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {desc['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _report_links(iot, task_id: str, report_type: str) -> list[str]:
    links: list[str] = []
    for page in iot.get_paginator("list_thing_registration_task_reports").paginate(
            taskId=task_id, reportType=report_type):
        links += page["resourceLinks"]
    return links


def _fetch(ctx, link: str) -> str:
    resp = requests.get(ctx.endpoint_url(link), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"report link answered HTTP {resp.status_code}"
    return resp.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A registration file whose second line lacks the template's parameter completes with one
    success and one failure: the valid device is registered and the failure is reported for that
    line, naming the reference it could not resolve.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/bulk-provisioning.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    iot = ctx.client("iot")

    bucket = ctx.unique_name("sim2real-iotmix-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket refuses an explicit LocationConstraint in.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    good = ctx.unique_name("sim2real-iotmix-dev-")
    lines = [json.dumps({"SerialId": good}), json.dumps({"Location": "bench-7"})]
    key = "fleet/mixed.jsonl"
    s3.put_object(Bucket=bucket, Key=key, Body=("\n".join(lines) + "\n").encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    role_name = ctx.unique_name("sim2real-iotmix-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{key}"},
            {"Effect": "Allow",
             "Action": ["iot:CreateThing", "iot:DescribeThing", "iot:UpdateThing",
                        "iot:RegisterThing", "iot:ListThingGroupsForThing",
                        "iot:UpdateThingGroupsForThing", "iot:ListThingPrincipals"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="bulk", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bulk"), "NoSuchEntity"))

    template = json.dumps({
        "Parameters": {"SerialId": {"Type": "String"}},
        "Resources": {"device": {"Type": "AWS::IoT::Thing",
                                 "Properties": {"ThingName": {"Ref": "SerialId"}}}},
    })

    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=good), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            task_id = iot.start_thing_registration_task(
                templateBody=template, inputFileBucket=bucket, inputFileKey=key, roleArn=role_arn,
            )["taskId"]
            break
        except ClientError as exc:
            # A fresh role may not be assumable by iot.amazonaws.com until IAM propagates it.
            if exc.response["Error"]["Message"] not in _PROPAGATING:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the role never became assumable by iot.amazonaws.com in 10 attempts")

    desc = _settled(iot, task_id, 240)
    counts = (desc["status"], desc.get("successCount"), desc.get("failureCount"))
    assert counts == ("Completed", 1, 1), (
        f"(status, successCount, failureCount) was {counts!r}, expected ('Completed', 1, 1)")

    # Each report row's offset is the byte position just past its line's newline.
    ends = [len(lines[0]) + 1, len(lines[0]) + 1 + len(lines[1]) + 1]
    thing_arn = iot.describe_thing(thingName=good)["thingArn"]

    results = [json.loads(r) for u in _report_links(iot, task_id, "RESULTS")
               for r in _fetch(ctx, u).splitlines() if r.strip()]
    got = [(r["lineNumber"], r["offset"], (r["response"] or {}).get("ResourceArns")) for r in results]
    want = [(1, ends[0], {"device": thing_arn})]
    assert got == want, f"RESULTS rows (line, offset, ResourceArns) were {got!r}, expected {want!r}"

    errors = [json.loads(r) for u in _report_links(iot, task_id, "ERRORS")
              for r in _fetch(ctx, u).splitlines() if r.strip()]
    # The message ends in a per-request suffix; its stable part names the unresolved parameter.
    unresolved = "Invalid registration template. Cannot resolve reference value: {Ref=SerialId}"
    got = [(r["lineNumber"], r["offset"], r["response"], unresolved in (r.get("errorMessage") or ""))
           for r in errors]
    want = [(2, ends[1], None, True)]
    assert got == want, (
        f"ERRORS rows (line, offset, response, message names {{Ref=SerialId}}) were {got!r}, "
        f"expected {want!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
