"""update-stopped-pipeline-applies-units-and-stays-stopped."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stopped-pipeline-applies-units-and-stays-stopped"
GROUP = "lifecycle"
SERVICES = ["osis"]

_SETTLED = {"ACTIVE", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED"}


def _left(ctx, cap_s: float) -> float:
    """The wait's cap, cut to the runner's remaining time less a 5 s margin."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 5.0))


def _status_after_wait(osis, name: str, wanted: set[str], cap_s: float) -> str:
    """Read GetPipeline every 2 s until its Status is one of ``wanted``; raise at the cap."""
    deadline = time.monotonic() + cap_s
    seen = None
    while True:
        seen = osis.get_pipeline(PipelineName=name)["Pipeline"]["Status"]
        if seen in wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline status stayed {seen!r}, never one of {sorted(wanted)}")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
        lambda: iam.delete_role(RoleName=role),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _drop_pipeline(ctx, osis, name: str) -> None:
    """Delete once the pipeline is settled, then read until it is gone."""
    try:
        _status_after_wait(osis, name, _SETTLED, _left(ctx, 900))
        osis.delete_pipeline(PipelineName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + _left(ctx, 600)
    while True:
        try:
            osis.get_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} still present after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePipeline on a STOPPED pipeline is accepted, records the new MaxUnits that GetPipeline
    then reports, and leaves the pipeline STOPPED rather than starting it.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/pipeline--stop-start.html
    """
    osis = ctx.client("osis")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-osis-upst-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    role = ctx.unique_name("sim2real-osis-upst-")
    policy = "write-sink-bucket"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "osis-pipelines.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }],
        }),
    )

    name = ctx.unique_name("sim2real-upst-")[:28]
    body = (
        'version: "2"\n'
        "update-check:\n"
        "  source:\n"
        "    http:\n"
        '      path: "/events"\n'
        "  sink:\n"
        "    - s3:\n"
        f'        bucket: "{bucket}"\n'
        "        codec:\n"
        "          json:\n"
        "        aws:\n"
        f'          sts_role_arn: "{role_arn}"\n'
        f'          region: "{ctx.region}"\n'
        "        threshold:\n"
        "          event_count: 10\n"
        '          event_collect_timeout: "120s"\n'
    )
    # A new role can take a few seconds before the service may assume it.
    for attempt in range(10):
        try:
            osis.create_pipeline(
                PipelineName=name, MinUnits=1, MaxUnits=1,
                PipelineConfigurationBody=body, Tags=tag,
            )
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == 9 or "Unable to assume the STS role" not in message:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_pipeline(ctx, osis, name))

    _status_after_wait(osis, name, {"ACTIVE"}, _left(ctx, 1200))

    osis.stop_pipeline(PipelineName=name)
    _status_after_wait(osis, name, {"STOPPED"}, _left(ctx, 900))

    osis.update_pipeline(PipelineName=name, MinUnits=1, MaxUnits=2)
    # Only a read that already shows the new units proves the update landed; grade its status.
    deadline = time.monotonic() + _left(ctx, 900)
    while True:
        held = osis.get_pipeline(PipelineName=name)["Pipeline"]
        seen = (held["MinUnits"], held["MaxUnits"], held["Status"])
        if seen == (1, 2, "STOPPED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after the update GetPipeline still reports (MinUnits, MaxUnits, Status) {seen!r},"
                " expected (1, 2, 'STOPPED')"
            )
        time.sleep(2)

    for _ in range(3):
        time.sleep(2)
        later = osis.get_pipeline(PipelineName=name)["Pipeline"]
        again = (later["MinUnits"], later["MaxUnits"], later["Status"])
        assert again == (1, 2, "STOPPED"), (
            f"the updated pipeline moved on to (MinUnits, MaxUnits, Status) {again!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
