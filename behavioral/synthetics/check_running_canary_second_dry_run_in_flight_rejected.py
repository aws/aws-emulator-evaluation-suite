"""running-canary-second-dry-run-in-flight-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "running-canary-second-dry-run-in-flight-rejected"
GROUP = "dry-run"
SERVICES = ["synthetics"]

_HANDLER_JS = "exports.handler = async () => ({ ok: true });\n"
_IN_FLIGHT = {"CREATING", "STARTING", "UPDATING", "STOPPING", "DELETING"}
_PLAIN_NODE = re.compile(r"^syn-nodejs-(\d+)\.(\d+)$")
_DRY_RUN_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; raises itself when the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tolerating(undo, *absent_codes: str):
    """Cleanup wrapper: ``absent_codes`` mean already gone, any other failure raises."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return run_it


def _cap(ctx, wanted: float, reserve: float = 120.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(20.0, min(wanted, left - reserve))


def _plain_node_runtime(synth) -> str:
    """Newest non-deprecated runtime of the browserless syn-nodejs-<major>.<minor> family."""
    picks = []
    kwargs: dict = {}
    while True:
        page = synth.describe_runtime_versions(**kwargs)
        for item in page["RuntimeVersions"]:
            m = _PLAIN_NODE.match(item["VersionName"])
            if m and not item.get("DeprecationDate"):
                picks.append(((int(m.group(1)), int(m.group(2))), item["VersionName"]))
        if not page.get("NextToken"):
            break
        kwargs = {"NextToken": page["NextToken"]}
    assert picks, "DescribeRuntimeVersions offered no current syn-nodejs-<major>.<minor> runtime"
    return max(picks)[1]


def _artifact_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cdr-").lower()
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)

    def purge() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_tolerating(purge, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _execution_role(ctx, iam, bucket: str) -> str:
    """A Lambda-trusted role allowed only what a canary run writes: its artifacts, logs, metrics."""
    role = ctx.unique_name("sim2real-cdr-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "CloudWatchSynthetics"}}},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="run-writes", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_tolerating(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="run-writes"), "NoSuchEntity"))
    return arn


def _wait_state(ctx, read, accept: set, what: str, budget_s: float = 240.0) -> str:
    """Poll ``read()`` until it leaves the in-flight states; raise unless it lands in ``accept``."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    seen = None
    while True:
        seen = read()
        if seen in accept or (seen not in _IN_FLIGHT and seen != "RUNNING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} at the deadline")
        time.sleep(2)
    assert seen in accept, f"{what}: settled in {seen!r}, expected one of {sorted(accept)!r}"
    return seen


def _clear_lambda_logs(logs, canary: str, budget_s: float = 120.0) -> None:
    """Remove the canary function's log groups until three consecutive reads show none."""
    prefix = f"/aws/lambda/cwsyn-{canary}"
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        found = [g["logGroupName"]
                 for page in logs.get_paginator("describe_log_groups").paginate(
                     logGroupNamePrefix=prefix)
                 for g in page["logGroups"]]
        quiet = quiet + 1 if not found else 0
        for group in found:
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} kept coming back: {found!r}")
            time.sleep(2)


def _retire_canary(synth, name: str, budget_s: float = 300.0) -> None:
    """Stop the canary if it runs, delete it once idle, and wait until reads say it is gone."""
    deadline = time.monotonic() + budget_s
    stop_sent = delete_sent = False
    while time.monotonic() < deadline:
        try:
            state = synth.get_canary(Name=name)["Canary"]["Status"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "RUNNING" and not stop_sent:
            synth.stop_canary(Name=name)
            stop_sent = True
        elif state not in _IN_FLIGHT | {"RUNNING"} and not delete_sent:
            synth.delete_canary(Name=name, DeleteLambda=True)
            delete_sent = True
        time.sleep(2)
    raise AssertionError(f"canary {name} was not gone {budget_s}s into its teardown")


def _canary_ready(ctx, synth, logs, *, bucket: str, role_arn: str, runtime: str) -> str:
    """Create an hourly canary and return its name once READY.

    A role this new may not be assumable by Lambda yet, which leaves the canary in ERROR; that
    canary is retired and the create repeated, at most three times.
    """
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("nodejs/node_modules/heartbeat.js", _HANDLER_JS)
    # fixed-wait: no IAM read reports when a new role becomes assumable by Lambda.
    time.sleep(12)
    last = None
    for attempt in range(3):
        name = ctx.unique_name("sim2real-")
        ctx.on_cleanup(lambda n=name: _clear_lambda_logs(logs, n))
        synth.create_canary(
            Name=name, RuntimeVersion=runtime, ExecutionRoleArn=role_arn,
            Code={"ZipFile": blob.getvalue(), "Handler": "heartbeat.handler"},
            ArtifactS3Location=f"s3://{bucket}/artifacts",
            Schedule={"Expression": "rate(1 hour)"},
            ProvisionedResourceCleanup="AUTOMATIC", Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda n=name: _retire_canary(synth, n))
        state = _wait_state(ctx, lambda n=name: synth.get_canary(Name=n)["Canary"]["Status"]["State"],
                            {"READY", "ERROR"}, "canary creation")
        if state == "READY":
            return name
        last = synth.get_canary(Name=name)["Canary"]["Status"]
        if "assume" not in last.get("StateReason", "").lower():
            break
        _retire_canary(synth, name)
        time.sleep(6 * (attempt + 1))
    raise AssertionError(f"canary never became READY; last status {last!r}")


def _all_runs(synth, name: str, run_type: str) -> list:
    """Every run of ``run_type`` GetCanaryRuns lists for the canary, across pages."""
    runs: list = []
    kwargs = {"Name": name, "RunType": run_type}
    while True:
        page = synth.get_canary_runs(**kwargs)
        runs += page["CanaryRuns"]
        if not page.get("NextToken"):
            return runs
        kwargs["NextToken"] = page["NextToken"]


def _runs_settled(ctx, synth, name: str, run_type: str, *, dry_id: str | None = None,
                  budget_s: float = 180.0) -> list:
    """Runs of ``run_type`` (of one dry run when ``dry_id``) once one is listed and none RUNNING."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    runs: list = []
    while True:
        runs = [r for r in _all_runs(synth, name, run_type)
                if dry_id is None or r.get("DryRunConfig", {}).get("DryRunId") == dry_id]
        if runs and all(r["Status"]["State"] != "RUNNING" for r in runs):
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(f"{run_type} runs of the canary never settled: {runs!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RUNNING canary accepts a dry run and stays RUNNING, but refuses a second one while the
    first is in flight; the identical call is accepted once the first dry run has finished.

    Reference: https://docs.aws.amazon.com/AmazonSynthetics/latest/APIReference/API_StartCanaryDryRun.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/performing-safe-canary-upgrades.html
    """
    synth = ctx.client("synthetics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = _artifact_bucket(ctx, s3)
    role_arn = _execution_role(ctx, iam, bucket)
    runtime = _plain_node_runtime(synth)
    name = _canary_ready(ctx, synth, logs, bucket=bucket, role_arn=role_arn, runtime=runtime)

    def main_state() -> str:
        return synth.get_canary(Name=name)["Canary"]["Status"]["State"]

    def finish_dry_run(dry_id: str) -> list:
        _wait_state(ctx, lambda: synth.get_canary(Name=name, DryRunId=dry_id)["Canary"]["Status"]["State"],
                    {"STOPPED", "READY", "ERROR"}, "dry run")
        return _runs_settled(ctx, synth, name, "DRY_RUN", dry_id=dry_id)

    synth.start_canary(Name=name)
    _wait_state(ctx, main_state, {"RUNNING"}, "canary start")
    scheduled = _runs_settled(ctx, synth, name, "CANARY_RUN")
    scheduled_ids = sorted(r["Id"] for r in scheduled)
    assert [r["Status"]["State"] for r in scheduled] == ["PASSED"], (
        f"the started canary's first run ended {[r['Status']['State'] for r in scheduled]!r}"
    )

    first = synth.start_canary_dry_run(Name=name)["DryRunConfig"]["DryRunId"]
    assert isinstance(first, str) and _DRY_RUN_ID.fullmatch(first), (
        f"the accepted dry run's DryRunId {first!r} is not a lowercase UUID"
    )

    got = _refusal(lambda: synth.start_canary_dry_run(Name=name))
    assert got == (
        "ValidationException", "Cannot dryrun canary as canary's existing dryrun is not in a valid state."
    ), f"a second dry run while the first was in flight answered {got!r}"

    first_runs = finish_dry_run(first)
    assert [r["Status"]["State"] for r in first_runs] == ["PASSED"], (
        f"the accepted dry run's runs ended {[r['Status']['State'] for r in first_runs]!r}"
    )
    owners = sorted({r["DryRunConfig"]["DryRunId"] == first for r in _all_runs(synth, name, "DRY_RUN")})
    assert owners == [True], "a dry run other than the accepted one recorded runs"
    assert main_state() == "RUNNING", "a dry run moved the RUNNING canary out of RUNNING"

    again = synth.start_canary_dry_run(Name=name)["DryRunConfig"]["DryRunId"]
    assert isinstance(again, str) and _DRY_RUN_ID.fullmatch(again), (
        f"the later dry run's DryRunId {again!r} is not a lowercase UUID"
    )
    assert again != first, "the dry run accepted after the first one finished reused its DryRunId"
    again_runs = finish_dry_run(again)
    assert [r["Status"]["State"] for r in again_runs] == ["PASSED"], (
        f"the later dry run's runs ended {[r['Status']['State'] for r in again_runs]!r}"
    )

    assert main_state() == "RUNNING", "the canary left RUNNING after its dry runs"
    after = sorted(r["Id"] for r in _all_runs(synth, name, "CANARY_RUN"))
    assert after == scheduled_ids, (
        f"dry runs changed the scheduled run list from {len(scheduled_ids)} to {len(after)} run(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
