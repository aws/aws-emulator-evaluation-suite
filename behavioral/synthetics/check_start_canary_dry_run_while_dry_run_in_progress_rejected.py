"""start-canary-dry-run-while-dry-run-in-progress-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-canary-dry-run-while-dry-run-in-progress-rejected"
GROUP = "dry-run"
SERVICES = ["synthetics"]

_SCRIPT = "exports.handler = async () => 'dry-run-probe';\n"
_BUSY = {"CREATING", "STARTING", "RUNNING", "UPDATING", "STOPPING"}


def _error_of(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _gone(fn, *codes: str):
    """A cleanup that runs ``fn`` and treats only ``codes`` as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _newest_puppeteer(synth) -> str:
    """The most recently released runtime of the Puppeteer family with no deprecation date."""
    found = []
    token = None
    while True:
        page = synth.describe_runtime_versions(**({"NextToken": token} if token else {}))
        found += [
            rv for rv in page["RuntimeVersions"]
            if rv["VersionName"].startswith("syn-nodejs-puppeteer-") and not rv.get("DeprecationDate")
        ]
        token = page.get("NextToken")
        if not token:
            break
    assert found, "DescribeRuntimeVersions listed no supported syn-nodejs-puppeteer runtime"
    return max(found, key=lambda rv: rv["ReleaseDate"])["VersionName"]


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-drc-")
    args = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_then_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_gone(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-drc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "CloudWatchSynthetics"}}},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="canary-run", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="canary-run"),
                         "NoSuchEntity"))
    return arn


def _reap_canary_logs(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete the canary's Lambda log groups until three reads in a row find none."""
    prefix = f"/aws/lambda/cwsyn-{name}"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = [g["logGroupName"] for p in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in p["logGroups"]]
        clean = 0 if groups else clean + 1
        for group in groups:
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} kept reappearing: {groups!r}")
            time.sleep(2)


def _delete_canary(synth, name: str, budget_s: float = 300.0) -> None:
    """Delete the canary once nothing is in flight on it, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    sent = False
    while time.monotonic() < deadline:
        try:
            state = synth.get_canary(Name=name)["Canary"]["Status"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and state not in _BUSY | {"DELETING"}:
            try:
                synth.delete_canary(Name=name, DeleteLambda=True)
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        time.sleep(2)
    raise AssertionError(f"canary {name} still present {budget_s}s into its teardown")


def _settle(ctx, read, what: str, budget_s: float = 240.0) -> str:
    """Poll ``read()`` for a state outside the in-flight set and return it."""
    deadline = time.monotonic() + min(budget_s, max(30.0, (ctx.time_left() or budget_s) - 90))
    state = None
    while time.monotonic() < deadline:
        state = read()
        if state not in _BUSY:
            return state
        time.sleep(2)
    raise AssertionError(f"{what} still in flight at its deadline; last state {state!r}")


def _ready_canary(ctx, synth, logs, *, bucket: str, role_arn: str, runtime: str) -> str:
    """Create a canary and return its name once READY.

    Lambda refuses a just-created execution role until IAM has propagated it, and the canary then
    settles in ERROR; such a canary is deleted and the create retried, a bounded number of times.
    """
    pkg = io.BytesIO()
    with zipfile.ZipFile(pkg, "w") as zf:
        zf.writestr("nodejs/node_modules/probe.js", _SCRIPT)
    # fixed-wait: IAM exposes no condition that says a new role is assumable by Lambda yet.
    time.sleep(10)
    status = None
    for attempt in range(4):
        name = ctx.unique_name("sim2real-")
        ctx.on_cleanup(lambda n=name: _reap_canary_logs(logs, n))
        synth.create_canary(
            Name=name, Code={"ZipFile": pkg.getvalue(), "Handler": "probe.handler"},
            ArtifactS3Location=f"s3://{bucket}/runs", ExecutionRoleArn=role_arn,
            Schedule={"Expression": "rate(0 minute)"}, RuntimeVersion=runtime,
            ProvisionedResourceCleanup="AUTOMATIC", Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda n=name: _delete_canary(synth, n))
        state = _settle(ctx, lambda n=name: synth.get_canary(Name=n)["Canary"]["Status"]["State"],
                        "canary create")
        status = synth.get_canary(Name=name)["Canary"]["Status"]
        if state == "READY":
            return name
        if "cannot be assumed" not in status.get("StateReason", ""):
            break
        _delete_canary(synth, name)
        time.sleep(5 * (attempt + 1))
    raise AssertionError(f"canary never reached READY; last status {status!r}")


def _run_states(ctx, synth, name: str, run_id: str, budget_s: float = 60.0) -> list[str]:
    """Terminal states of the dry run ``run_id``'s runs, polled until one is listed and none runs."""
    deadline = time.monotonic() + min(budget_s, max(15.0, (ctx.time_left() or budget_s) - 90))
    states: list[str] = []
    while time.monotonic() < deadline:
        runs = synth.get_canary_runs(Name=name, RunType="DRY_RUN")["CanaryRuns"]
        states = [r["Status"]["State"] for r in runs
                  if r.get("DryRunConfig", {}).get("DryRunId") == run_id]
        if states and "RUNNING" not in states:
            return states
        time.sleep(2)
    raise AssertionError(f"dry run's runs never settled; last states {states!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A canary runs one dry run at a time: a second StartCanaryDryRun while the first is in flight
    is refused with ValidationException and starts nothing, and the same call succeeds once it ends.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/performing-safe-canary-upgrades.html
    """
    synth = ctx.client("synthetics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    runtime = _newest_puppeteer(synth)
    name = _ready_canary(ctx, synth, logs, bucket=bucket, role_arn=role_arn, runtime=runtime)

    first = synth.start_canary_dry_run(Name=name)["DryRunConfig"]["DryRunId"]

    code, message = _error_of(lambda: synth.start_canary_dry_run(Name=name))
    assert (code, message) == (
        "ValidationException", "Cannot dryrun canary as canary's existing dryrun is not in a valid state."
    ), f"second dry run answered {(code, message)!r}"

    def dry_state(run_id: str) -> str:
        return synth.get_canary(Name=name, DryRunId=run_id)["Canary"]["Status"]["State"]

    _settle(ctx, lambda: dry_state(first), "first dry run")
    passed = _run_states(ctx, synth, name, first)
    assert passed == ["PASSED"], f"the accepted dry run's runs ended {passed!r}, expected ['PASSED']"
    runs = synth.get_canary_runs(Name=name, RunType="DRY_RUN")["CanaryRuns"]
    owners = sorted({r["DryRunConfig"]["DryRunId"] for r in runs})
    assert owners == [first], f"dry runs recorded for {len(owners)} id(s), expected only the accepted one"

    second = synth.start_canary_dry_run(Name=name)["DryRunConfig"]["DryRunId"]
    assert second != first, "a dry run started after the first ended reused the first DryRunId"
    _settle(ctx, lambda: dry_state(second), "second dry run")
    later = _run_states(ctx, synth, name, second)
    assert later == ["PASSED"], f"the later dry run's runs ended {later!r}, expected ['PASSED']"

    main = synth.get_canary(Name=name)["Canary"]
    assert (main["Status"]["State"], main["RuntimeVersion"]) == ("READY", runtime), (
        f"the canary itself moved to {(main['Status']['State'], main['RuntimeVersion'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
