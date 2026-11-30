"""get-activity-task-on-deleted-activity-rejected-and-trail-records-its-error-code."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-activity-task-on-deleted-activity-rejected-and-trail-records-its-error-code"
GROUP = "eventing"
SERVICES = ["cloudtrail", "s3", "stepfunctions"]

_ACTIVITY_TYPE = "AWS::StepFunctions::Activity"
_ROUND_GAP_S = 60.0
_MAX_ROUNDS = 15
_DELIVERY_WAIT_S = 1500.0
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _wait_budget(ctx, cap_s: float) -> float:
    """The capped wait, shortened so it ends before the runner's own deadline."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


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


def _empty_and_remove_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a file landing late is deleted on the next pass."""
    for attempt in range(5):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"DeleteObjects refused {len(errors)} key(s): {errors[:2]!r}")
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 4:
                raise
        time.sleep(2.0 * 2**attempt)


def _read_new_logs(s3, bucket: str, prefix: str, seen: dict) -> None:
    """Parse every CloudTrail log file under the prefix that has not been read yet."""
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"{prefix}/AWSLogs/")
    for page in pages:
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in seen or not key.endswith(".json.gz"):
                continue
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            seen[key] = json.loads(gzip.decompress(raw)).get("Records", [])


def _records(seen: dict, event_name: str) -> list:
    return [r for rs in seen.values() for r in rs if r.get("eventName") == event_name]


def _new_role(ctx, iam) -> str:
    """A role Step Functions may assume; activity tasks need no permissions of their own."""
    name = ctx.unique_name("sim2real-xsvc-actrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """A STANDARD machine, retried while the fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-actsm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
            continue
        ctx.on_cleanup(lambda: _delete_machine(sfn, arn))
        _assert_arn(ctx, arn, "stateMachine", name)
        return arn
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str, budget_s: float = 30.0) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after delete: {arn!r}")
        time.sleep(2.0)


def _assert_arn(ctx, arn: str, kind: str, name: str) -> None:
    """A Step Functions ARN names this Region, this account, the resource kind and its name."""
    shape = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{kind}:{re.escape(name)}"
    assert re.fullmatch(shape, arn), f"the {kind} ARN does not have the {kind} ARN shape for {name!r}"


def _assert_request_id(rid) -> None:
    assert isinstance(rid, str) and _UUID.fullmatch(rid), (
        f"request id is not a lowercase UUID: length {len(rid or '')}"
    )


def _claim_task(sfn, activity_arn: str, worker: str) -> tuple[str, str]:
    """(taskToken, request id) from GetActivityTask, polling again once on an empty answer."""
    for _ in range(3):
        got = sfn.get_activity_task(activityArn=activity_arn, workerName=worker)
        if got.get("taskToken"):
            _assert_request_id(got["ResponseMetadata"]["RequestId"])
            return got["taskToken"], got["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"GetActivityTask returned no task three times for {activity_arn!r}")


def _await_execution(sfn, execution_arn: str, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s: {execution_arn!r}")
        time.sleep(1.0)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)
        _await_execution(sfn, execution_arn, 20.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetActivityTask on a deleted activity is refused with ActivityDoesNotExist, and a trail
    selecting that ARN records the refusal as a data event carrying the same code and message.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html
    """
    sts = ctx.client("sts")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    iam = ctx.client("iam")
    # GetActivityTask holds the connection open for up to 60 s while it waits for a task.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-goneact-")
    prefix = "trail"
    trail_name = ctx.unique_name("sim2real-xsvc-goneact-")
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail_name}"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "LogWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/{prefix}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))

    live_name = ctx.unique_name("sim2real-xsvc-live-")
    live = sfn.create_activity(name=live_name,
                               tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(lambda: sfn.delete_activity(activityArn=live))
    _assert_arn(ctx, live, "activity", live_name)
    gone_name = ctx.unique_name("sim2real-xsvc-gone-")
    gone = sfn.create_activity(name=gone_name,
                               tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(lambda: sfn.delete_activity(activityArn=gone))
    _assert_arn(ctx, gone, "activity", gone_name)
    sfn.delete_activity(activityArn=gone)
    # The message quotes the ARN asked for: a fixed lead-in, then text ending in the activity name.
    lead, tail = "Activity Does Not Exist: '", f":activity:{gone_name}'"

    def refused_as_gone(code: str, message: str) -> bool:
        return code == "ActivityDoesNotExist" and message.startswith(lead) and message.endswith(tail)

    role_arn = _new_role(ctx, iam)
    machine = _new_machine(ctx, sfn, role_arn, {
        "StartAt": "Work",
        "States": {"Work": {"Type": "Task", "Resource": live, "TimeoutSeconds": 300, "End": True}},
    })

    for attempt in range(8):
        try:
            ct.create_trail(Name=trail_name, S3BucketName=bucket, S3KeyPrefix=prefix,
                            IsMultiRegionTrail=False, IncludeGlobalServiceEvents=False,
                            TagsList=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A fresh bucket policy can take a moment before CloudTrail sees it.
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail_name), "TrailNotFoundException"))
    ct.put_event_selectors(TrailName=trail_name, AdvancedEventSelectors=[{
        "Name": "live-and-deleted",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [_ACTIVITY_TYPE]},
            {"Field": "resources.ARN", "Equals": [live, gone]},
        ],
    }])
    ct.start_logging(Name=trail_name)
    assert ct.get_trail_status(Name=trail_name)["IsLogging"] is True, "StartLogging left the trail off"

    worker = ctx.unique_name("sim2real-worker-")
    served_ids: list[str] = []
    refused: dict[str, tuple[str, str]] = {}

    def one_round() -> None:
        name = ctx.unique_name("sim2real-run-")
        execution = sfn.start_execution(stateMachineArn=machine, name=name,
                                        input=json.dumps({"round": name}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda ex=execution: _stop_if_running(sfn, ex),
                                 "ExecutionDoesNotExist"))
        token, rid = _claim_task(sfn, live, worker)
        sfn.send_task_success(taskToken=token, output=json.dumps({"served": name}))
        done = _await_execution(sfn, execution)
        assert done["status"] == "SUCCEEDED" and json.loads(done["output"]) == {"served": name}, (
            f"the live activity's execution must succeed with the worker's output: "
            f"{done['status']!r} {done.get('output')!r}"
        )
        served_ids.append(rid)
        try:
            got = sfn.get_activity_task(activityArn=gone, workerName=worker)
        except ClientError as exc:
            err = exc.response["Error"]
            rid = exc.response["ResponseMetadata"]["RequestId"]
            _assert_request_id(rid)
            refused[rid] = (err["Code"], err["Message"])
            return
        raise AssertionError(f"GetActivityTask on a deleted activity succeeded: {sorted(got)!r}")

    logs: dict = {}
    budget = _wait_budget(ctx, _DELIVERY_WAIT_S)
    deadline = time.monotonic() + budget
    one_round()
    code, message = next(iter(refused.values()))
    assert refused_as_gone(code, message), (
        f"GetActivityTask on the deleted activity: expected ActivityDoesNotExist with a message "
        f"starting {lead!r} and ending {tail!r}, got {code!r}, lead-in matches="
        f"{message.startswith(lead)}, ending matches={message.endswith(tail)}"
    )
    last_round = time.monotonic()
    pair = None
    # Trails deliver log files in batches about every five minutes; keep calling until both land.
    while pair is None:
        _read_new_logs(s3, bucket, prefix, logs)
        events = _records(logs, "GetActivityTask")
        bad = next((r for r in events if r.get("requestID") in refused), None)
        good = next((r for r in events if r.get("requestID") in served_ids), None)
        if bad is not None and good is not None:
            pair = (bad, good)
            break
        if time.monotonic() > deadline:
            status = ct.get_trail_status(Name=trail_name)
            raise AssertionError(
                f"the trail did not deliver both GetActivityTask data events in {budget:.0f}s: "
                f"refused seen={bad is not None}, served seen={good is not None}, after "
                f"{len(served_ids)} round(s); LatestDeliveryError={status.get('LatestDeliveryError')!r}"
            )
        if time.monotonic() - last_round >= _ROUND_GAP_S and len(served_ids) < _MAX_ROUNDS:
            one_round()
            last_round = time.monotonic()
        time.sleep(2.0)

    bad, good = pair
    assert len(set(refused.values())) == 1 and all(refused_as_gone(*v) for v in refused.values()), (
        f"every call on the deleted activity is refused alike: {len(set(refused.values()))} "
        f"distinct answer(s), codes {sorted({c for c, _ in refused.values()})!r}"
    )
    caller = refused[bad["requestID"]]
    assert bad.get("errorCode") == caller[0] and bad.get("errorMessage") == caller[1], (
        f"the logged refusal carries the code and message the caller got: code "
        f"{bad.get('errorCode')!r} vs {caller[0]!r}, message matches="
        f"{bad.get('errorMessage') == caller[1]}"
    )
    assert bad.get("eventCategory") == "Data" and bad.get("managementEvent") is False, (
        f"the refused call is still a data event: eventCategory {bad.get('eventCategory')!r}, "
        f"managementEvent {bad.get('managementEvent')!r}"
    )
    assert (bad.get("requestParameters") or {}).get("activityArn") == gone, (
        f"the refused event names the deleted activity: "
        f"{sorted((bad.get('requestParameters') or {}))!r}"
    )
    assert "errorCode" not in good and (good.get("requestParameters") or {}).get("activityArn") == live, (
        f"the served call on the live activity logs no error: errorCode {good.get('errorCode')!r}"
    )
    assert good.get("eventSource") == bad.get("eventSource") == "states.amazonaws.com", (
        f"eventSource: served {good.get('eventSource')!r}, refused {bad.get('eventSource')!r}"
    )

    # The machine is deleted here rather than only in cleanup: a STANDARD machine can take
    # longer to disappear than the cleanup allows, and its role must outlive it.
    _delete_machine(sfn, machine, budget_s=180.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
