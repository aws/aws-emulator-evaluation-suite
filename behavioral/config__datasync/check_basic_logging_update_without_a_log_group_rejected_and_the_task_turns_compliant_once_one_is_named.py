"""basic-logging-update-without-a-log-group-rejected-and-the-task-turns-compliant-once-one-is-named."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-logging-update-without-a-log-group-rejected-and-the-task-turns-compliant-once-one-is-named"
GROUP = "e2e"
SERVICES = ["config", "datasync"]

_TASK_TYPE = "AWS::DataSync::Task"
_VERDICT_WAIT_S = 900.0
_TAG = [{"Key": "sim2real", "Value": "config-datasync"}]


def _calm(fn):
    """Call fn, waiting out a bounded run of throttle answers."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("throttle loop exhausted")


def _teardown(undo, *not_found):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo():
        try:
            _calm(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, ok, cap_s, what):
    """Poll read() until ok(value), inside both cap_s and the check's remaining time."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + span
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not observed; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _hand_back_recording(ctx, cfg):
    """A Region holds one customer recorder and one delivery channel: note them, clear them for
    this check's own, and register their return so it runs after every other teardown."""
    recorders = [
        r
        for r in _calm(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    on = {
        s["name"]
        for s in _calm(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    channels = _calm(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for r in recorders:
            spec = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            _calm(lambda s=spec: cfg.put_configuration_recorder(ConfigurationRecorder=s))
        for c in channels:
            _calm(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for r in recorders:
            if r["name"] in on:
                _calm(lambda n=r["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for r in recorders:
        _calm(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _calm(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in recorders:
        _calm(lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _bucket(ctx, s3):
    """One bucket: Config delivers snapshots into it and both DataSync locations sit in it."""
    name = ctx.unique_name("sim2real-cfgds-").lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_drop():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        _teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket")()

    ctx.on_cleanup(empty_and_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAG})
    return name


def _role(ctx, iam, service, label, statements):
    """A role only `service` may assume in this account, carrying one inline policy."""
    name = ctx.unique_name(f"sim2real-cfgds-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]

    def drop():
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _record_tasks(ctx, cfg, role_arn, bucket):
    """This check's recorder, limited to DataSync tasks, with its channel into the bucket, started."""
    recorder = ctx.unique_name("sim2real-cfgds-rec-")[:256]
    spec = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "resourceTypes": [_TASK_TYPE],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    for attempt in range(10):
        try:
            _calm(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=spec))
            break
        except ClientError as exc:
            # A fresh role is not yet assumable; IAM reports no moment when it becomes so.
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )
    channel = ctx.unique_name("sim2real-cfgds-ch-")[:256]
    for attempt in range(10):
        try:
            _calm(lambda: cfg.put_delivery_channel(DeliveryChannel={"name": channel, "s3BucketName": bucket}))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientDeliveryPolicyException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
            "NoSuchDeliveryChannelException",
        )
    )
    _calm(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=recorder))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )


def _location(ctx, ds, bucket, role_arn, subdir):
    """An S3 location on a prefix of the bucket, reached through the access role."""
    for attempt in range(8):
        try:
            arn = ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                Subdirectory=subdir,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=_TAG,
            )["LocationArn"]
            break
        except ClientError as exc:
            # DataSync assumes the access role at create; a fresh role needs time to reach it.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(3.0 * (attempt + 1))
    ctx.on_cleanup(lambda a=arn: ds.delete_location(LocationArn=a))
    form = rf"arn:aws:datasync:{re.escape(ctx.region)}:{ctx.account}:location/loc-[0-9a-f]+"
    assert re.fullmatch(form, arn), f"CreateLocationS3 returned a LocationArn off the documented form: {arn!r}"
    return arn


def _log_group(ctx, logs):
    """A log group with the resource policy DataSync tasks of this account need to write to it."""
    group = ctx.unique_name("sim2real-cfgds-lg-")[:512]
    logs.create_log_group(logGroupName=group, tags={"sim2real": "config-datasync"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    policy_name = ctx.unique_name("sim2real-cfgds-lp-")[:255]
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datasync.amazonaws.com"},
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"{arn}:*",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnLike": {"aws:SourceArn": f"arn:aws:datasync:{ctx.region}:{ctx.account}:task/*"},
                },
            }
        ],
    }
    logs.put_resource_policy(policyName=policy_name, policyDocument=json.dumps(doc))
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_resource_policy(policyName=policy_name), "ResourceNotFoundException")
    )
    return arn


def _task(ctx, ds, src, dst, **extra):
    """A Basic-mode task that is never started, so it moves nothing."""
    for attempt in range(8):
        try:
            arn = ds.create_task(
                SourceLocationArn=src, DestinationLocationArn=dst, TaskMode="BASIC", Tags=_TAG, **extra
            )["TaskArn"]
            break
        except ClientError as exc:
            # CreateTask tests the locations through the access role, which may not have reached S3 yet.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(3.0 * (attempt + 1))
    ctx.on_cleanup(lambda a=arn: ds.delete_task(TaskArn=a))
    form = rf"arn:aws:datasync:{re.escape(ctx.region)}:{ctx.account}:task/task-[0-9a-f]+"
    assert re.fullmatch(form, arn), f"CreateTask returned a TaskArn off the documented form: {arn!r}"
    return arn


def _verdicts(cfg, rule):
    found = {}
    args = {"ConfigRuleName": rule, "ComplianceTypes": ["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE"]}
    while True:
        page = _calm(lambda: cfg.get_compliance_details_by_config_rule(**args))
        for res in page["EvaluationResults"]:
            q = res["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            found[q["ResourceId"]] = (q["ResourceType"], res["ComplianceType"])
        if not page.get("NextToken"):
            return found
        args["NextToken"] = page["NextToken"]


def _drop_rule(cfg, rule):
    for attempt in range(10):
        try:
            _calm(lambda: cfg.delete_config_rule(ConfigRuleName=rule))
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            # An evaluation still running holds the rule until it ends.
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(3.0 * (attempt + 1))


def _setup(ctx, cfg, s3, iam, ds):
    """Recording of DataSync tasks, and two S3 locations a task can join."""
    _hand_back_recording(ctx, cfg)
    bucket = _bucket(ctx, s3)
    recorder_role = _role(
        ctx,
        iam,
        "config.amazonaws.com",
        "rec",
        [
            {"Effect": "Allow", "Action": ["datasync:Describe*", "datasync:List*"], "Resource": "*"},
            {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    )
    _record_tasks(ctx, cfg, recorder_role, bucket)
    access_role = _role(
        ctx,
        iam,
        "datasync.amazonaws.com",
        "s3",
        [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
                "Resource": f"arn:aws:s3:::{bucket}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:GetObject", "s3:GetObjectTagging",
                           "s3:ListMultipartUploadParts", "s3:PutObject", "s3:PutObjectTagging"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
        ],
    )
    src = _location(ctx, ds, bucket, access_role, "/from/")
    dst = _location(ctx, ds, bucket, access_role, "/to/")
    return src, dst


def _put_rule(ctx, cfg):
    rule = ctx.unique_name("sim2real-cfgds-rule-")[:128]
    ctx.on_cleanup(lambda: _drop_rule(cfg, rule))
    _calm(
        lambda: cfg.put_config_rule(
            ConfigRule={
                "ConfigRuleName": rule,
                "Source": {"Owner": "AWS", "SourceIdentifier": "DATASYNC_TASK_LOGGING_ENABLED"},
                "Scope": {"ComplianceResourceTypes": [_TASK_TYPE]},
            },
            Tags=_TAG,
        )
    )
    return rule


def _rule_status(cfg, rule):
    return _calm(lambda: cfg.describe_config_rule_evaluation_status(ConfigRuleNames=[rule]))[
        "ConfigRulesEvaluationStatus"
    ]


def _refusal(fn):
    """(code, message) of the error fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
    "resource:account-singleton:logs-resource-policy",
)
def run(ctx) -> None:
    """UpdateTask setting BASIC logging with no log group is refused with InvalidRequestException,
    so DATASYNC_TASK_LOGGING_ENABLED reports the unchanged task NON_COMPLIANT; naming the log group
    lands and the rule re-evaluates the task COMPLIANT.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/configure-logging.html
    """
    cfg = ctx.client("config")
    ds = ctx.client("datasync")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    src, dst = _setup(ctx, cfg, s3, iam, ds)
    group_arn = _log_group(ctx, logs)
    task = _task(ctx, ds, src, dst, Name="quiet", Options={"LogLevel": "OFF"})
    # Config names a task by the id at the end of its ARN.
    task_id = task.rsplit("/", 1)[1]

    level = "BASIC"
    got = _refusal(lambda: ds.update_task(TaskArn=task, Options={"LogLevel": level}))
    want = f"No LogLevel may be set without a CloudWatch Log Group ARN. LogLevel was set to {level}."
    assert got == ("InvalidRequestException", want), (
        f"BASIC logging without a log group must be refused, got {got!r}"
    )
    after = ds.describe_task(TaskArn=task)
    assert (after.get("CloudWatchLogGroupArn"), after["Options"]["LogLevel"]) == (None, "OFF"), (
        f"the refused update must leave the task as it was, it shows "
        f"{(after.get('CloudWatchLogGroupArn') is not None, after['Options']['LogLevel'])!r}"
    )

    rule = _put_rule(ctx, cfg)
    first = _until(
        ctx, lambda: _verdicts(cfg, rule), lambda v: task_id in v, _VERDICT_WAIT_S, "a verdict for the task"
    )
    assert first[task_id] == (_TASK_TYPE, "NON_COMPLIANT"), (
        f"the task the refused update left with logging off must be NON_COMPLIANT, got {first[task_id]!r}"
    )

    ds.update_task(TaskArn=task, CloudWatchLogGroupArn=group_arn, Options={"LogLevel": "BASIC"})
    landed = ds.describe_task(TaskArn=task)
    assert (landed.get("CloudWatchLogGroupArn"), landed["Options"]["LogLevel"]) == (group_arn, "BASIC"), (
        f"the update naming the log group must land, the task shows level {landed['Options']['LogLevel']!r}"
    )

    try:
        final = _until(
            ctx,
            lambda: _verdicts(cfg, rule),
            lambda v: v.get(task_id, (None, None))[1] == "COMPLIANT",
            _VERDICT_WAIT_S,
            "the task turning COMPLIANT",
        )
    except AssertionError as exc:
        raise AssertionError(f"{exc}; evaluation status {_rule_status(cfg, rule)!r}") from None
    assert final[task_id] == (_TASK_TYPE, "COMPLIANT"), f"re-evaluated verdict {final[task_id]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
