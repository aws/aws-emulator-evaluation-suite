"""trail-activity-selector-records-get-activity-task-only-for-the-selected-activity."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-activity-selector-records-get-activity-task-only-for-the-selected-activity"
GROUP = "eventing"
SERVICES = ["cloudtrail", "s3", "stepfunctions"]

_ACTIVITY_TYPE = "AWS::StepFunctions::Activity"
_ROUND_GAP_S = 60.0
_MAX_ROUNDS = 20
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


def _claim_task(sfn, activity_arn: str, worker: str) -> tuple[str, str]:
    """(taskToken, request id) from GetActivityTask, polling again once on an empty answer."""
    for _ in range(3):
        got = sfn.get_activity_task(activityArn=activity_arn, workerName=worker)
        if got.get("taskToken"):
            rid = got["ResponseMetadata"]["RequestId"]
            assert _UUID.fullmatch(rid), f"GetActivityTask request id is not a lowercase UUID: length {len(rid)}"
            return got["taskToken"], rid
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A trail data selector on one activity ARN delivers that activity's GetActivityTask calls
    as data events naming the activity and worker, and none for an unselected activity.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cloud-trail.html
    """
    sts = ctx.client("sts")
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    iam = ctx.client("iam")
    # GetActivityTask holds the connection open for up to 60 s while it waits for a task.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-acttrail-")
    prefix = "audit"
    trail_name = ctx.unique_name("sim2real-xsvc-acttrail-")
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail_name}"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    scoped = {"StringEquals": {"aws:SourceArn": trail_arn}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclRead", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": scoped},
            {"Sid": "TrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/{prefix}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))

    selected_name = ctx.unique_name("sim2real-xsvc-picked-")
    selected = sfn.create_activity(name=selected_name,
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(lambda: sfn.delete_activity(activityArn=selected))
    _assert_arn(ctx, selected, "activity", selected_name)
    other_name = ctx.unique_name("sim2real-xsvc-ignored-")
    other = sfn.create_activity(name=other_name,
                                tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(lambda: sfn.delete_activity(activityArn=other))
    _assert_arn(ctx, other, "activity", other_name)

    role_arn = _new_role(ctx, iam)
    machine = _new_machine(ctx, sfn, role_arn, {
        "StartAt": "Both",
        "States": {"Both": {"Type": "Parallel", "End": True, "Branches": [
            {"StartAt": "Picked", "States": {"Picked": {
                "Type": "Task", "Resource": selected, "TimeoutSeconds": 300, "End": True}}},
            {"StartAt": "Ignored", "States": {"Ignored": {
                "Type": "Task", "Resource": other, "TimeoutSeconds": 300, "End": True}}},
        ]}},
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
        "Name": "one-activity",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [_ACTIVITY_TYPE]},
            {"Field": "resources.ARN", "Equals": [selected]},
        ],
    }])
    ct.start_logging(Name=trail_name)
    assert ct.get_trail_status(Name=trail_name)["IsLogging"] is True, "StartLogging left the trail off"

    worker = ctx.unique_name("sim2real-worker-")
    picked_ids: list[str] = []
    tokens: dict[str, str] = {}
    ignored_ids: list[str] = []

    def one_round() -> str:
        name = ctx.unique_name("sim2real-run-")
        execution = sfn.start_execution(stateMachineArn=machine, name=name,
                                        input=json.dumps({"round": name}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda ex=execution: _stop_if_running(sfn, ex),
                                 "ExecutionDoesNotExist"))
        tok_a, rid_a = _claim_task(sfn, selected, worker)
        tok_b, rid_b = _claim_task(sfn, other, worker)
        sfn.send_task_success(taskToken=tok_a, output=json.dumps({"branch": "picked"}))
        sfn.send_task_success(taskToken=tok_b, output=json.dumps({"branch": "ignored"}))
        done = _await_execution(sfn, execution)
        assert done["status"] == "SUCCEEDED", f"execution ended {done['status']!r}, not SUCCEEDED"
        assert json.loads(done["output"]) == [{"branch": "picked"}, {"branch": "ignored"}], (
            f"the Parallel output must carry both workers' results in branch order: "
            f"{done['output']!r}"
        )
        picked_ids.append(rid_a)
        tokens[rid_a] = tok_a
        ignored_ids.append(rid_b)
        return rid_a

    logs: dict = {}
    budget = _wait_budget(ctx, _DELIVERY_WAIT_S)
    deadline = time.monotonic() + budget
    one_round()
    last_round = time.monotonic()
    found = None
    # Trails deliver log files in batches about every five minutes; keep calling until one lands.
    while found is None:
        _read_new_logs(s3, bucket, prefix, logs)
        found = next((r for r in _records(logs, "GetActivityTask")
                      if r.get("requestID") in picked_ids), None)
        if found is not None:
            break
        if time.monotonic() > deadline:
            status = ct.get_trail_status(Name=trail_name)
            raise AssertionError(
                f"no GetActivityTask data event for the selected activity reached the trail's "
                f"bucket in {budget:.0f}s after {len(picked_ids)} call(s); {len(logs)} file(s) "
                f"read; LatestDeliveryError={status.get('LatestDeliveryError')!r}"
            )
        if time.monotonic() - last_round >= _ROUND_GAP_S and len(picked_ids) < _MAX_ROUNDS:
            one_round()
            last_round = time.monotonic()
        time.sleep(2.0)

    assert found.get("eventSource") == "states.amazonaws.com", (
        f"eventSource: expected 'states.amazonaws.com', got {found.get('eventSource')!r}"
    )
    assert found.get("eventCategory") == "Data" and found.get("managementEvent") is False, (
        f"GetActivityTask on an activity is a data event: eventCategory "
        f"{found.get('eventCategory')!r}, managementEvent {found.get('managementEvent')!r}"
    )
    params = found.get("requestParameters") or {}
    assert params.get("activityArn") == selected and params.get("workerName") == worker, (
        f"requestParameters must name the selected activity and the worker: got keys "
        f"{sorted(params)!r}, activity matches={params.get('activityArn') == selected}, "
        f"worker matches={params.get('workerName') == worker}"
    )
    assert "errorCode" not in found, f"a served task logged errorCode {found.get('errorCode')!r}"
    assert found.get("readOnly") is False, (
        f"GetActivityTask claims a task, a write: expected readOnly False, got {found.get('readOnly')!r}"
    )
    logged_token = (found.get("responseElements") or {}).get("taskToken")
    assert logged_token == tokens[found["requestID"]], (
        f"responseElements.taskToken must be the token that call handed the worker: "
        f"present={logged_token is not None}, length {len(logged_token or '')} vs "
        f"{len(tokens[found['requestID']])}"
    )
    kinds = [(r.get("type"), r.get("ARN") == selected) for r in found.get("resources") or []]
    assert (_ACTIVITY_TYPE, True) in kinds, (
        f"resources must list the selected activity as {_ACTIVITY_TYPE}: got {kinds!r}"
    )
    assert found.get("recipientAccountId") == ctx.account and found.get("awsRegion") == ctx.region, (
        f"account/region: account matches={found.get('recipientAccountId') == ctx.account}, "
        f"region {found.get('awsRegion')!r} vs {ctx.region!r}"
    )

    # One more round after the first delivery: once its event arrives, every earlier call of
    # both activities has had its chance to be delivered too.
    barrier = one_round()
    while True:
        _read_new_logs(s3, bucket, prefix, logs)
        if any(r.get("requestID") == barrier for r in _records(logs, "GetActivityTask")):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the GetActivityTask made after the first delivery never reached the trail "
                f"in {budget:.0f}s; {len(logs)} file(s) read"
            )
        time.sleep(2.0)

    events = _records(logs, "GetActivityTask")
    logged = {r.get("requestID") for r in events}
    # A trail just started may miss its first calls; from the first delivered one on, it is live.
    since_live = picked_ids[picked_ids.index(found["requestID"]):]
    assert set(since_live) <= logged, (
        f"every GetActivityTask on the selected activity from the first delivered one on is "
        f"logged: {len(set(since_live) - logged)} of {len(since_live)} missing"
    )
    stray = [r for r in events if (r.get("requestParameters") or {}).get("activityArn") == other
             or r.get("requestID") in ignored_ids]
    assert stray == [], (
        f"the selector names one activity ARN, yet {len(stray)} of {len(ignored_ids)} "
        f"GetActivityTask call(s) on the other activity were logged"
    )
    send_success = [r for r in _records(logs, "SendTaskSuccess") if r.get("eventCategory") == "Data"]
    assert send_success == [], (
        f"the activity data events are GetActivityTask only, yet {len(send_success)} "
        f"SendTaskSuccess data event(s) were delivered"
    )

    # The machine is deleted here rather than only in cleanup: a STANDARD machine can take
    # longer to disappear than the cleanup allows, and its role must outlive it.
    _delete_machine(sfn, machine, budget_s=180.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
