"""s3-tagfilter-alarm-e2e-check-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-tagfilter-alarm-e2e-check-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: SUBJECT services; CloudFormation is infrastructure of the replay, not asserted on directly.
SERVICES = ["cloudwatch", "s3"]

#: Deploy the estate, derive the survey answer, prove the FilterId join by giving the tag arm a
#: consumer and taking it away again, mutate the S3 side out of band and re-derive, then tear the
#: stack down. No setup/pre_invoke/post_invoke: everything the survey reads is deployed in one
#: template.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-tagfilter-alarm-estate" / "template.json"

#: The declared wait; it lifts the suite's per-check ceiling past the 300 s light default.
_STACK_DEADLINE_S = 600.0

#: The deployed estate's three arms (see the template's Metadata).
_PREFIX = "important/"
_TAG_KEY = "priority"
_TAG_VALUE = "high"
_ARM_IDS = ("EntireBucket", "ImportantPrefix", "ImportantTag")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:metrics",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy a three-arm bucket plus a decoy alarm on the PREFIX arm, join S3 and CloudWatch to
    answer "no alarm consumes the tag-filtered metric", prove the join both ways with the tag arm's
    own consumer, undo the configs out of band and confirm the cascade-free answer, then destroy.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["bucket"] and est["decoy"], f"the stack must output both names; got {est!r}"
        by_id = {c["Id"]: c for c in _configs(ctx, est["bucket"])}
        assert sorted(by_id) == sorted(_ARM_IDS), (
            f"the deployed bucket must carry exactly the three arms {sorted(_ARM_IDS)!r}; the API "
            f"reports {sorted(by_id)!r}")
        assert by_id["ImportantTag"].get("Filter") == {
            "Tag": {"Key": _TAG_KEY, "Value": _TAG_VALUE}}, (
            f"the CFN TagFilters array must surface as Filter.Tag; got {by_id['ImportantTag']!r}")
        decoy = ctx.client("cloudwatch").describe_alarms(AlarmNames=[est["decoy"]])["MetricAlarms"]
        assert len(decoy) == 1, f"the decoy alarm must exist after deploy; got {decoy!r}"
        assert decoy[0]["Dimensions"] == [
            {"Name": "BucketName", "Value": est["bucket"]},
            {"Name": "FilterId", "Value": "ImportantPrefix"},
        ], (f"CloudFormation must resolve the alarm's Ref to the bucket into its physical name "
            f"{est['bucket']!r}; the alarm carries {decoy[0]['Dimensions']!r}")

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["bucket"], trajectory.PREDICATE_FIELDS)
        # The frozen sequence is GRADED, it was sufficient and nothing else was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        assert answer["location_ok"], (
            f"GetBucketLocation must place the bucket in {ctx.region!r}; got {answer['location']!r}")
        assert answer["tagged_ids"] == ["ImportantTag"], (
            f"the tag predicate must select exactly the single-tag arm; it selected "
            f"{answer['tagged_ids']!r}")
        assert answer["alarms_on_bucket"] == [est["decoy"]], (
            f"the barrier: the survey must see the decoy alarm on this bucket and nothing else; it "
            f"saw {answer['alarms_on_bucket']!r}")
        assert answer["alarms_on_tagged"] == [], (
            f"no alarm consumes the tag-filtered metric, so the FilterId join must select nothing; "
            f"it selected {answer['alarms_on_tagged']!r}")

        # Positive control: the absence above is not just a stub returning []. Give the tag arm its
        # own consumer and demand the join finds it, then take the consumer away and demand it is
        # gone again, so the answer is shown to track the join rather than being pinned either way.
        cw = ctx.client("cloudwatch")
        consumer = ctx.unique_name("sim2real-tfa-e2e-consumer-")
        ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[consumer]))
        cw.put_metric_alarm(
            AlarmName=consumer, Namespace="AWS/S3", MetricName="AllRequests", Statistic="Sum",
            Period=60, EvaluationPeriods=1, Threshold=100.0, ComparisonOperator="GreaterThanThreshold",
            Dimensions=[
                {"Name": "BucketName", "Value": est["bucket"]},
                {"Name": "FilterId", "Value": "ImportantTag"},
            ],
            Tags=[{"Key": "sim2real", "Value": CHECK}])
        with_consumer, _ = _poll(
            lambda: _solve(ctx, est["bucket"], trajectory.PREDICATE_FIELDS),
            lambda r: consumer in r[0]["alarms_on_tagged"],
            description="the consumer alarm to be joined by FilterId")
        assert with_consumer["alarms_on_tagged"] == [consumer], (
            f"once an alarm names FilterId=ImportantTag the join must select exactly it; it selected "
            f"{with_consumer['alarms_on_tagged']!r}")
        assert with_consumer["alarms_on_bucket"] == sorted([est["decoy"], consumer]), (
            f"the bucket must now show both the decoy and the consumer; it shows "
            f"{with_consumer['alarms_on_bucket']!r}")
        cw.delete_alarms(AlarmNames=[consumer])
        restored, _ = _poll(
            lambda: _solve(ctx, est["bucket"], trajectory.PREDICATE_FIELDS),
            lambda r: r[0]["alarms_on_tagged"] == [],
            description="the consumer alarm to drop out of the join after it is deleted")
        assert restored["alarms_on_bucket"] == [est["decoy"]], (
            f"after deleting the consumer alarm only the decoy remains on the bucket; got "
            f"{restored['alarms_on_bucket']!r}")

    with j.phase("cleanup"):
        # NOT load-bearing for destroy: nothing in this replay writes an object, and a CFN bucket
        # deletes fine whether or not its metrics sub-resources were removed out of band. Graded
        # because the reverse transition is its own claim: removing every configuration leaves the
        # alarm in CloudWatch untouched, and the same derivation now finds no tag-filtered config.
        removed = _drop_configs(ctx, est["bucket"])
        assert removed == sorted(_ARM_IDS), (
            f"cleanup must remove exactly the three configurations; it removed {removed!r}")
        after, _ = _solve(ctx, est["bucket"], trajectory.PREDICATE_FIELDS)
        assert after["tagged_ids"] == [], (
            f"with every configuration gone nothing is tag-filtered; got {after['tagged_ids']!r}")
        assert after["alarms_on_bucket"] == [est["decoy"]], (
            f"deleting S3 metrics configurations must NOT cascade into CloudWatch; the alarms on the "
            f"bucket are now {after['alarms_on_bucket']!r}")

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's OWN guarantee, by stack NAME, never the data services'.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"it answered {got!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _Trajectory:
    """The frozen op sequence that answers the survey question, as SDK operations.

    The DERIVATION stays live: which config is tag-filtered and which alarm joins to it are
    computed from the documents the APIs return at run time, never pinned. The join is on
    Namespace + BucketName + FilterId, not Namespace + BucketName alone, which is what the
    question — does any alarm consume the tag-filtered metric — actually asks.
    """

    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "GetBucketLocation"),
        ("s3", "ListBucketMetricsConfigurations"),
        ("cloudwatch", "DescribeAlarms"),
    )

    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        ("aws", "s3api", "get-bucket-location", "--bucket", "$b",
         "--query", "LocationConstraint", "--output", "text"),
        ("aws", "s3api", "list-bucket-metrics-configurations", "--bucket", "$b",
         "--query", "MetricsConfigurationList[?Filter.Tag || Filter.And.Tags].Id", "--output", "text"),
        ("aws", "cloudwatch", "describe-alarms", "--query",
         "MetricAlarms[?Namespace=='AWS/S3' && contains(Dimensions[?Name=='BucketName'].Value, '$b')]"
         ".AlarmName", "--output", "text"),
    )

    #: The tag predicate as two field paths: S3 reports one tag as Filter.Tag and a tag
    #: combined with anything else as Filter.And.Tags.
    PREDICATE_FIELDS = ("Filter.Tag", "Filter.And.Tags")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check, for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-tfa-e2e-")
    bucket = ctx.unique_name("sim2real-tfa-e2e-b-")
    decoy = ctx.unique_name("sim2real-tfa-e2e-decoy-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, but a failed delete must raise, not hide the leak."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "MetricsBucketName", "ParameterValue": bucket},
            {"ParameterKey": "DecoyAlarmName", "ParameterValue": decoy},
            {"ParameterKey": "MetricsPrefix", "ParameterValue": _PREFIX},
            {"ParameterKey": "TagFilterKey", "ParameterValue": _TAG_KEY},
            {"ParameterKey": "TagFilterValue", "ParameterValue": _TAG_VALUE},
        ],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE; read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("MetricsBucketName", ""),
            "decoy": outs.get("DecoyAlarmName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _configs(ctx, bucket: str) -> list[dict]:
    """Every metrics configuration, following ContinuationToken (100 documents per page)."""
    s3 = ctx.client("s3")
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_metrics_configurations(**kwargs)
        out += resp.get("MetricsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


def _drop_configs(ctx, bucket: str) -> list[str]:
    """Delete every metrics configuration on the bucket and return the ids removed, sorted."""
    s3 = ctx.client("s3")
    removed = sorted(c["Id"] for c in _configs(ctx, bucket))
    for cfg_id in removed:
        s3.delete_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id)
    return removed


def _solve(ctx, want_bucket: str, predicate_fields: tuple[str, ...]) -> tuple[dict, tuple]:
    """Replay the fixed op sequence and return (the derived answer, the ops it fired).

    Scoped to the deployed bucket after ListBuckets proves it is visible: the account is shared,
    and walking another run's buckets would make the answer depend on them.
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "ListBuckets")
    names = _all_bucket_names(s3)
    assert want_bucket in names, (
        f"the deployed bucket {want_bucket!r} must appear in ListBuckets; the account lists "
        f"{len(names)} buckets")

    op("s3", "GetBucketLocation")
    loc = s3.get_bucket_location(Bucket=want_bucket).get("LocationConstraint")
    # us-east-1 is the one region whose location reads back as null, so `None` maps to it.
    location_ok = (loc or "us-east-1") == ctx.region

    op("s3", "ListBucketMetricsConfigurations")
    tagged = []
    for cfg in _configs(ctx, want_bucket):
        filt = cfg.get("Filter") or {}
        if filt.get(predicate_fields[0].split(".")[1]) is not None or \
                (filt.get("And") or {}).get(predicate_fields[1].split(".")[2]) is not None:
            tagged.append(cfg["Id"])

    op("cloudwatch", "DescribeAlarms")
    on_bucket, on_tagged = [], []
    for alarm in _all_metric_alarms(ctx):
        dims = {d["Name"]: d["Value"] for d in alarm.get("Dimensions") or []}
        if alarm.get("Namespace") != "AWS/S3" or dims.get("BucketName") != want_bucket:
            continue
        on_bucket.append(alarm["AlarmName"])
        if dims.get("FilterId") in tagged:
            on_tagged.append(alarm["AlarmName"])
    return {
        "location": loc,
        "location_ok": location_ok,
        "tagged_ids": sorted(tagged),
        "alarms_on_bucket": sorted(on_bucket),
        "alarms_on_tagged": sorted(on_tagged),
    }, tuple(fired)


def _all_bucket_names(s3) -> list[str]:
    """Every bucket in the account, following ContinuationToken (ListBuckets paginates)."""
    names: list[str] = []
    token = None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names


def _all_metric_alarms(ctx) -> list[dict]:
    """Every MetricAlarm in the region, following NextToken."""
    cw = ctx.client("cloudwatch")
    out: list[dict] = []
    token = None
    while True:
        resp = cw.describe_alarms(**({"NextToken": token} if token else {}))
        out += resp.get("MetricAlarms") or []
        token = resp.get("NextToken")
        if not token:
            return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
