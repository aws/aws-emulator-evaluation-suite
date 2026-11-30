"""s3-tagfilter-alarm-cli-bucket-name-query-overcounts-without-the-filter-id."""

from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3-tagfilter-alarm-cli-bucket-name-query-overcounts-without-the-filter-id"
GROUP = "alarm-on-filter-metric"
SERVICES = ["cloudwatch", "s3"]


#: The bucket's three metrics-configuration arms:
#: no filter, a prefix filter, and a single-tag filter. Only the third is tag-filtered.
_ARMS = (
    ("EntireBucket", None),
    ("ImportantPrefix", {"Prefix": "important/"}),
    ("ImportantTag", {"Tag": {"Key": "priority", "Value": "high"}}),
)


def _put_arms(ctx, bucket: str) -> None:
    """Install the three arms on the bucket; they are bucket sub-resources and go with it."""
    s3 = ctx.client("s3")
    for cfg_id, flt in _ARMS:
        doc: dict = {"Id": cfg_id}
        if flt is not None:
            doc["Filter"] = flt
        s3.put_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id, MetricsConfiguration=doc)


@tags("axis:happy-path", "cap:c2", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A BucketName-only alarm query matches every alarm on the bucket, the prefix arm's included;
    adding a FilterId predicate narrows it to the tag arm's alarm. --alarm-names tolerates a name
    that was never created: it neither errors nor appears in either answer.
    """

    require_tools("aws")
    bucket = _bucket(ctx, "cli")
    _put_arms(ctx, bucket)
    tag_alarm = _alarm(ctx, bucket, "ImportantTag", label="cli-tag")
    pfx_alarm = _alarm(ctx, bucket, "ImportantPrefix", label="cli-pfx")
    ghost_alarm = ctx.unique_name("sim2real-tfa-cli-ghost-")  # named, never put
    scope = sorted([tag_alarm, pfx_alarm])
    # Scope --alarm-names to exactly these three so other alarms in the account cannot enter the
    # answer, and so the ghost name's absence from both answers is attributable to it, not to luck.
    names = sorted([tag_alarm, pfx_alarm, ghost_alarm])
    by_bucket = (f"MetricAlarms[?Namespace=='AWS/S3' && "
                 f"contains(Dimensions[?Name=='BucketName'].Value, '{bucket}')].AlarmName")
    by_filter = (f"MetricAlarms[?Namespace=='AWS/S3' && "
                 f"contains(Dimensions[?Name=='BucketName'].Value, '{bucket}') && "
                 f"contains(Dimensions[?Name=='FilterId'].Value, 'ImportantTag')].AlarmName")

    coarse = _cli_names(ctx, names, by_bucket)
    assert coarse == scope, (
        f"the BucketName-only JMESPath query matches BOTH alarms on the bucket, the prefix arm's "
        f"included, and the ghost name must neither error nor appear; the CLI printed {coarse!r}")
    sharp = _cli_names(ctx, names, by_filter)
    assert sharp == [tag_alarm], (
        f"adding the FilterId predicate must narrow the answer to the tag arm's alarm alone; the "
        f"CLI printed {sharp!r}")


def _bucket(ctx, label: str) -> str:
    """A fresh bucket in ctx.region, deleted at teardown (its metrics configurations go with it)."""
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    kwargs: dict = {"Bucket": name}
    # Transport fork only, never an assertion: us-east-1 is the one region whose CreateBucket must
    # OMIT a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket(Bucket=name))
    return name

def _alarm(ctx, bucket: str, filter_id: str | None, *, label: str, metric: str = "AllRequests",
           **overrides) -> str:
    """Put a metric alarm on an AWS/S3 metric keyed by BucketName (+ FilterId); return its name.

    The delete is registered BEFORE the put, so a put that half-succeeds still cannot leak, and
    DeleteAlarms of a name that never landed is a silent success on CloudWatch.
    """
    cw = ctx.client("cloudwatch")
    name = ctx.unique_name(f"sim2real-tfa-{label}-")
    ctx.on_cleanup(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]))
    dims = [{"Name": "BucketName", "Value": bucket}]
    if filter_id is not None:
        dims.append({"Name": "FilterId", "Value": filter_id})
    params = dict(
        AlarmName=name, Namespace="AWS/S3", MetricName=metric, Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
        Dimensions=dims,
    )
    params.update(overrides)
    cw.put_metric_alarm(**params)
    return name

def _cli_names(ctx, names: list[str], query: str) -> list[str]:
    """Run `aws cloudwatch describe-alarms` for the named alarms with a --query; sorted names."""
    proc = subprocess.run(
        ["aws", "cloudwatch", "describe-alarms", "--alarm-names", *names,
         "--query", query, "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 0, f"the aws CLI failed ({proc.returncode}): {proc.stderr.strip()!r}"
    return sorted(json.loads(proc.stdout) or [])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
