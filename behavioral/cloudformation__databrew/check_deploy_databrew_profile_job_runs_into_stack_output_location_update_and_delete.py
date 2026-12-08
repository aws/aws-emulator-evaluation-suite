"""deploy-databrew-profile-job-runs-into-stack-output-location-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-databrew-profile-job-runs-into-stack-output-location-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "databrew"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_INPUT_KEY = "arrivals/harbour.csv"
# Five vessels; the job samples the first three rows, so the profile counts three.
_INPUT_CSV = (
    "vessel,berth,tonnage\n"
    "Aster,B4,1200\nBryony,B1,860\nCalla,B4,2300\nDahlia,B2,410\nErica,B1,990\n"
)
_PROFILE_PREFIX = "profiles/"
_RUN_ENDED = frozenset({"SUCCEEDED", "FAILED", "TIMEOUT", "STOPPED"})


def _template(names, timeout_min=None, layer=None, with_job=True):
    """Bucket, a role reading the input and writing profiles, a dataset, then the profile job."""
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": names["bucket"],
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
            },
        }},
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "profile-harbour-arrivals", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow",
                     "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                     "Resource": {"Fn::GetAtt": ["Bucket", "Arn"]}},
                    {"Effect": "Allow", "Action": "s3:GetObject",
                     "Resource": {"Fn::Sub": "${Bucket.Arn}/arrivals/*"}},
                    {"Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"],
                     "Resource": {"Fn::Sub": "${Bucket.Arn}/" + _PROFILE_PREFIX + "*"}},
                ],
            }}],
        }},
        "Dataset": {"Type": "AWS::DataBrew::Dataset", "Properties": {
            "Name": names["dataset"], "Format": "CSV",
            "Input": {"S3InputDefinition": {"Bucket": {"Ref": "Bucket"},
                                            "Key": _INPUT_KEY}},
        }},
    }
    if with_job:
        resources["Job"] = {"Type": "AWS::DataBrew::Job", "Properties": {
            "Name": names["job"],
            "Type": "PROFILE",
            "DatasetName": {"Ref": "Dataset"},
            "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
            "OutputLocation": {"Bucket": {"Ref": "Bucket"}, "Key": _PROFILE_PREFIX},
            "JobSample": {"Mode": "CUSTOM_ROWS", "Size": 3},
            "EncryptionMode": "SSE-S3",
            "LogSubscription": "DISABLE",
            "MaxCapacity": 2,
            "MaxRetries": 0,
            "Timeout": timeout_min,
            "Tags": [{"Key": "sim2real-layer", "Value": layer}],
    }}
    outputs = {
        "DatasetRef": {"Value": {"Ref": "Dataset"}},
        "BucketRef": {"Value": {"Ref": "Bucket"}},
        "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
    }
    if with_job:
        outputs["JobRef"] = {"Value": {"Ref": "Job"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _failures(cf, stack_id):
    """(logical id, reason) of every *_FAILED event of the stack, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _own_tags(tag_map):
    """The job's tags without the aws:-reserved system keys."""
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


def _empty_bucket(s3, bucket):
    """Delete every object so the stack can delete its bucket; a bucket already gone is done."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)


def _settle_runs(ctx, brew, job):
    """Stop any run of ``job`` still going and wait until it ends, so the stack can delete it."""
    try:
        runs = paginate(brew, "list_job_runs", "JobRuns", Name=job)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for item in runs:
        if item.get("State") not in _RUN_ENDED:
            brew.stop_job_run(Name=job, RunId=item["RunId"])
            until(ctx, lambda rid=item["RunId"]: brew.describe_job_run(Name=job, RunId=rid),
                  lambda d: d["State"] in _RUN_ENDED, timeout_s=300.0)


_JOB_FIELDS = ("Name", "Type", "ResourceArn", "DatasetName", "RoleArn", "JobSample",
               "EncryptionMode", "LogSubscription", "MaxCapacity", "MaxRetries", "Timeout")


def _job_settings(described):
    """DescribeJob's templated fields, with the profile's S3 output location as OutputLocation."""
    got = {k: described.get(k) for k in _JOB_FIELDS}
    got["OutputLocation"] = [o.get("Location") for o in described.get("Outputs") or []]
    return got


def _listed_job_names(brew, job):
    return [j["Name"] for j in paginate(brew, "list_jobs", "Jobs") if j["Name"] == job]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A CloudFormation DataBrew profile job reads back with its template settings and, run, profiles
    the stack's dataset into the stack's output location; an update keeps the job, a delete ends it.
    """
    cf = ctx.client("cloudformation")
    brew = ctx.client("databrew")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnbrew-job-")
    names = {
        "bucket": ctx.unique_name("sim2real-cfnbrew-job-io-"),
        "dataset": ctx.unique_name("sim2real-cfnbrew-job-ds-"),
        "job": ctx.unique_name("sim2real-cfnbrew-job-j-"),
    }
    job = names["job"]

    # DataBrew reads the dataset's object when it creates a profile job, so the input lands first.
    stack_id = create_stack(ctx, cf, stack, _template(names, with_job=False),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    bucket = stack_outputs(cf, stack_id)["BucketRef"]
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=_INPUT_CSV.encode())
    ctx.on_cleanup(lambda b=bucket: _empty_bucket(s3, b))
    ctx.on_cleanup(lambda: _settle_runs(ctx, brew, job))

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, 30, "first"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"job-adding update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against the paginated ListJobs, an independent read from DescribeJob.
    listed = until(ctx, lambda: _listed_job_names(brew, job), bool)
    assert listed == [out["JobRef"]] == [job], (
        f"ListJobs found {listed!r} for Ref {out['JobRef']!r}, declared {job!r}"
    )
    described = brew.describe_job(Name=job)
    got = _job_settings(described)
    want = {
        "Name": job, "Type": "PROFILE",
        "ResourceArn": f"arn:{partition}:databrew:{ctx.region}:{ctx.account}:job/{job}",
        "DatasetName": names["dataset"], "RoleArn": out["RoleArn"],
        "JobSample": {"Mode": "CUSTOM_ROWS", "Size": 3}, "EncryptionMode": "SSE-S3",
        "LogSubscription": "DISABLE", "MaxCapacity": 2, "MaxRetries": 0, "Timeout": 30,
        "OutputLocation": [{"Bucket": bucket, "BucketOwner": ctx.account,
                            "Key": _PROFILE_PREFIX}],
    }
    assert got == want, f"DescribeJob read {got!r}, expected {want!r}"
    own = _own_tags(described.get("Tags"))
    assert own == {"sim2real": stack, "sim2real-layer": "first"}, f"job tags {own!r}"

    # The job's use: a run profiles the input under the templated output location.
    run_id = brew.start_job_run(Name=job)["RunId"]
    finished = until(ctx, lambda: brew.describe_job_run(Name=job, RunId=run_id),
                     lambda d: d["State"] in _RUN_ENDED, timeout_s=600.0)
    assert finished["State"] == "SUCCEEDED", (
        f"the profile run ended {finished['State']!r}: {finished.get('ErrorMessage')!r}"
    )
    assert (finished["JobName"], finished["DatasetName"]) == (job, names["dataset"]), (
        f"the run names job {finished['JobName']!r}, dataset {finished.get('DatasetName')!r}"
    )
    written = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket,
                                          Prefix=_PROFILE_PREFIX)]
    profiles = [k for k in written if k.endswith(".json")]
    assert len(profiles) == 1, f"objects under {_PROFILE_PREFIX!r}: {written!r}"
    profile = json.loads(s3.get_object(Bucket=bucket, Key=profiles[0])["Body"].read())
    summary = (profile.get("jobName"), profile.get("jobRunId"), profile.get("sampleSize"),
               sorted(c.get("name") for c in profile.get("columns", [])))
    assert summary == (job, run_id, 3, ["berth", "tonnage", "vessel"]), (
        f"profile (jobName, jobRunId, sampleSize, columns) read {summary!r}"
    )

    # Timeout and Tags update without interruption: the same job, read through DataBrew.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, 45, "second"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"timeout-changing update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    after = until(ctx, lambda: brew.describe_job(Name=job),
                  lambda d: d.get("Timeout") == 45
                  and _own_tags(d.get("Tags")).get("sim2real-layer") == "second")
    assert after["CreateDate"] == described["CreateDate"], (
        "the updated job's CreateDate changed; the update replaced the job instead of keeping it"
    )
    updated = _job_settings(after)
    assert updated == {**want, "Timeout": 45}, (
        f"updated DescribeJob read {updated!r}, expected {({**want, 'Timeout': 45})!r}"
    )
    own_after = _own_tags(after.get("Tags"))
    assert own_after == {"sim2real": stack, "sim2real-layer": "second"}, (
        f"updated job tags {own_after!r}"
    )

    _empty_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException", f"Job {job} wasn't found.")
    until_raises(ctx, lambda: brew.describe_job(Name=job))
    expect_error(lambda: brew.describe_job(Name=job), *gone)
    still = until(ctx, lambda: _listed_job_names(brew, job), lambda r: r == [])
    assert still == [], f"the deleted job is still listed: {still!r}"
    dead = ("ResourceNotFoundException", f"The job {job} wasn't found.")
    expect_error(lambda: brew.start_job_run(Name=job), *dead)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
