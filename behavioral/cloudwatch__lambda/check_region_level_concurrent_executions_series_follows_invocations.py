"""region-level-concurrent-executions-series-follows-invocations."""

from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "region-level-concurrent-executions-series-follows-invocations"
GROUP = "metrics"
SERVICES = ['cloudwatch', 'lambda']


_HANDLER = "import time\ndef handler(event, context):\n    time.sleep(2)\n    return 1\n"


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/lambda/latest/dg/monitoring-metrics.html
@tags("axis:happy-path", "cap:c3", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """After invocations, AWS/Lambda ConcurrentExecutions has a Region-level series (no dimensions)
    beside the per-function one; account-wide concurrency alarms watch that series.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/monitoring-metrics-types.html#concurrency-metrics
    """
    lam = ctx.client("lambda")
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-regconc-")
    role = _role(ctx, iam, "sim2real-regconc-", ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role,
                     Timeout=10, Code={"ZipFile": _zip({"index.py": _HANDLER})})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(lam, fn)
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    for _ in range(3):
        out = lam.invoke(FunctionName=fn, Payload=b"{}")
        assert "FunctionError" not in out, f"invoke failed: {out['Payload'].read()[:300]!r}"

    # ConcurrentExecutions aggregates in 60 s buckets; wait out the bucket's close before
    # trusting a Maximum read from it, rather than an early, still-filling one.
    time.sleep(65)

    def peak(dimensions):
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
        points = cw.get_metric_statistics(Namespace="AWS/Lambda", MetricName="ConcurrentExecutions",
                                          Dimensions=dimensions, StartTime=start, EndTime=end,
                                          Period=60, Statistics=["Maximum"])["Datapoints"]
        return max((p["Maximum"] for p in points), default=0.0)

    per_function = _poll(lambda: peak([{"Name": "FunctionName", "Value": fn}]), lambda v: v >= 1,
                         timeout_s=600, interval_s=15, what="per-function ConcurrentExecutions >= 1")
    region = _poll(lambda: peak([]), lambda v: v >= 1, timeout_s=300, interval_s=15,
                   what="Region-level ConcurrentExecutions >= 1")
    assert region >= per_function, (
        f"Region-level peak {region!r} is below the function's own peak {per_function!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, done, *, timeout_s: float, interval_s: float = 3.0, what: str = "condition"):
    """probe() until done(result); returns the result and raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _role(ctx, iam, prefix: str, actions: list) -> str:
    """An execution role Lambda can assume, allowed ``actions``; deleted at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, body in files.items():
            z.writestr(path, body)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "cannot be assumed" not in msg or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _wait_active(lam, fn: str) -> None:
    _poll(lambda: lam.get_function_configuration(FunctionName=fn),
          lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
          timeout_s=120, interval_s=2, what=f"{fn} Active")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
