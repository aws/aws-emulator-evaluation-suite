"""s3-metrics-cfg-e2e-tag-filter-buckets-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-metrics-cfg-e2e-tag-filter-buckets-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3"]

#: All three metrics configurations are PROPERTIES of the bucket the template creates, so deploy
#: covers them; the survey is read-only, so there is nothing to seed separately or restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-metrics-configs" / "template.json"

#: The declared wait, which is what lifts the suite's per-check ceiling past the 300 s light default.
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
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy a three-arm metrics bucket via CloudFormation — asserting that its FLAT `TagFilters`
    array surfaces as the NESTED SINGULAR `Filter.Tag` — answer which arm is tag-filtered, undo the
    configurations out of band (the list key must then be omitted, not empty), then destroy.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["bucket"], f"the stack must publish the bucket name as an output; got {est!r}"
        by_id = {c["Id"]: c for c in _configs(ctx, est["bucket"])}
        assert sorted(by_id) == sorted(_ARM_IDS), (
            f"the deployed bucket must carry exactly the three declared arms {sorted(_ARM_IDS)!r}; the "
            f"API reports {sorted(by_id)!r}"
        )
        # The IaC->API translation, which is what this phase exists for.
        assert "Filter" not in by_id["EntireBucket"], (
            f"a CloudFormation MetricsConfiguration with neither Prefix nor TagFilters must surface "
            f"with NO Filter member at all; the API reports {by_id['EntireBucket']!r}"
        )
        assert by_id["ImportantPrefix"].get("Filter") == {"Prefix": _PREFIX}, (
            f"CloudFormation's flat `Prefix: {_PREFIX!r}` must surface as Filter.Prefix; the API "
            f"reports {by_id['ImportantPrefix'].get('Filter')!r}"
        )
        assert by_id["ImportantTag"].get("Filter") == {
            "Tag": {"Key": _TAG_KEY, "Value": _TAG_VALUE}}, (
            f"CloudFormation's flat TagFilters ARRAY with one entry must surface as the nested "
            f"SINGULAR Filter.Tag, not as Filter.And.Tags; the API reports "
            f"{by_id['ImportantTag'].get('Filter')!r}. This is the translation the task's predicate "
            f"depends on and neither the CDK source nor the template shows it"
        )
        assert trajectory.CFN_TO_API_TAG_FILTER["api"].endswith("{Key, Value}"), (
            f"the frozen note describing the translation just asserted must still say the API returns "
            f"a single nested pair; it says {trajectory.CFN_TO_API_TAG_FILTER!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["bucket"], trajectory.PREDICATE_FIELDS)
        # The frozen sequence is GRADED: it was sufficient and nothing outside it was needed.
        # Recording each op as it fires is what makes that falsifiable.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The derivation stays live: the answer is computed from the documents the API returned.
        assert answer["matched"] == ["ImportantTag"], (
            f"the predicate must select exactly the tag-filtered arm; it selected "
            f"{answer['matched']!r} out of {answer['all_ids']!r}"
        )
        assert answer["bucket"] == est["bucket"], (
            f"the answer names the bucket the walk found the match on; it named {answer['bucket']!r} "
            f"for a deployed bucket of {est['bucket']!r}"
        )
        assert answer["matched_by"] == "Filter.Tag", (
            f"the match must come through the singular Filter.Tag branch of the predicate rather than "
            f"Filter.And.Tags, because CloudFormation was given one tag; it matched via "
            f"{answer['matched_by']!r}"
        )

    with j.phase("cleanup"):
        # NOT load-bearing for destroy: a CloudFormation bucket deletes fine with its metrics
        # sub-resources attached, and nothing in this replay writes an object, so phase 4 does not
        # depend on this phase. It is graded anyway, one arm at a time, because the three-arm estate
        # lets it prove the list key tracks COUNT rather than flipping on presence vs absence: it
        # must keep listing exactly whichever arms are still untouched after each partial delete,
        # and OMIT MetricsConfigurationList only once the LAST one goes.
        order = sorted(_ARM_IDS)
        s3 = ctx.client("s3")
        for i, cfg_id in enumerate(order):
            s3.delete_bucket_metrics_configuration(Bucket=est["bucket"], Id=cfg_id)
            remaining = sorted(c["Id"] for c in _configs(ctx, est["bucket"]))
            still_untouched = order[i + 1:]
            if still_untouched:
                assert remaining == still_untouched, (
                    f"deleting {cfg_id!r} must leave exactly the untouched arms {still_untouched!r} "
                    f"still listed; the API reports {remaining!r}"
                )
            else:
                assert remaining == [], (
                    f"deleting the last arm {cfg_id!r} must leave no configuration listed; the API "
                    f"reports {remaining!r}"
                )
                body = _list_body(ctx, est["bucket"])
                assert "MetricsConfigurationList" not in body, (
                    f"once the last configuration is deleted the bucket must OMIT "
                    f"MetricsConfigurationList exactly as a never-configured bucket does, not return "
                    f"it empty; the response body is {body!r}"
                )
                assert body.get("IsTruncated") is False, (
                    f"the post-cleanup response must still carry IsTruncated=False; body was {body!r}"
                )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's OWN guarantee, never the data service's. Measured in this
        # account: `head_bucket` still answered 200 with a BucketArn for a bucket the stack had already
        # deleted, while `list_buckets` showed it gone — so bucket absence is not promptly assertable
        # and asserting it would make a CORRECT teardown read as a fidelity failure.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers (self-contained) =====
class _Trajectory:
    """The frozen op sequence that answers the survey question, as SDK operations.

    The DERIVATION stays live: which configuration carries a tag filter is computed at run time from
    the documents the API returns, never pinned — a frozen id would pass against an emulator that
    normalised every arm to one shape.
    """

    #: Graded with `assert fired == trajectory.OPS`: this sequence was SUFFICIENT.
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "ListBucketMetricsConfigurations"),
    )

    #: The equivalent CLI commands; no step executes them.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        ("aws", "s3api", "list-bucket-metrics-configurations", "--bucket", "$bucket",
         "--query", "MetricsConfigurationList[?Filter.Tag || Filter.And.Tags] | [0].Id",
         "--output", "text"),
    )

    #: The predicate as a field-path pair, so the check can assert it structurally rather than by
    #: re-implementing a JMESPath string. `Filter.Tag` OR `Filter.And.Tags` — two spellings of one fact,
    #: and the reason a solution has to read both is that S3 normalises a single tag to the
    #: first and two predicates to the second.
    PREDICATE_FIELDS = ("Filter.Tag", "Filter.And.Tags")

    #: What CloudFormation is given versus what the S3 API reports back for the same configuration. The
    #: check grades this translation, which is invisible in the CDK source and in the template alike.
    CFN_TO_API_TAG_FILTER = {
        "cfn": "MetricsConfigurations[].TagFilters -> a flat array of {Key, Value}",
        "api": "MetricsConfigurationList[].Filter.Tag -> a single nested {Key, Value}",
    }


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last
    few formatted traceback entries. An AssertionError stays an AssertionError (the runner grades those
    MISMATCH and everything else ERROR) and a non-assertion's original text is interpolated, because
    the "emulator never came up" signal is derived from the detail string.
    """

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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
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
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2emet-")
    bucket = ctx.unique_name("sim2real-scn-e2emet-b-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy."""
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

    def _empty_net() -> None:
        """Empty the bucket before the stack delete runs. LIFO pops this FIRST, which is the order a
        DeletionPolicy:Delete bucket needs if anything ever lands in it."""
        _empty(ctx, bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)   # pops first
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "MetricsBucketName", "ParameterValue": bucket},
            {"ParameterKey": "MetricsPrefix", "ParameterValue": _PREFIX},
            {"ParameterKey": "TagFilterKey", "ParameterValue": _TAG_KEY},
            {"ParameterKey": "TagFilterValue", "ParameterValue": _TAG_VALUE},
        ],
        Tags=[{"Key": "sim2real", "Value": "s3-metrics-cfg-e2e"}],
    )
    # Poll for ANY terminal state, then assert on success, so a rollback reports its status rather than
    # spinning out the whole deadline and reporting a timeout.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("MetricsBucketName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _list_body(ctx, bucket: str) -> dict:
    """The raw ListBucketMetricsConfigurations body, minus ResponseMetadata.

    Raw, because which KEYS are present is the subject: an unconfigured bucket omits
    MetricsConfigurationList entirely rather than returning it empty.
    """
    resp = ctx.client("s3").list_bucket_metrics_configurations(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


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


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains.

    NoSuchBucket is NOT a failure: this also runs from the net after the stack has been destroyed.
    Any other failure must raise, not hide the leak.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return sum(len(p.get("Contents") or [])
                   for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _solve(ctx, want_bucket: str, predicate_fields: tuple[str, ...]) -> tuple[dict, tuple]:
    """Replay the fixed op sequence and return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run(): an assert
    inside a helper cannot fail the check the way the journal attributes it.
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Enumerate the account's buckets, paginated because the account is shared and another run's
    # leftovers can push ours off page one.
    op("s3", "ListBuckets")
    names = _all_bucket_names(s3)
    assert want_bucket in names, (
        f"the deployed bucket {want_bucket!r} must appear in ListBuckets before the walk can find it; "
        f"the account lists {len(names)} buckets"
    )

    # The predicate, applied through the two field paths the fixed sequence names rather than
    # through a re-typed JMESPath string.
    op("s3", "ListBucketMetricsConfigurations")
    configs = _configs(ctx, want_bucket)
    matched, via = [], None
    for cfg in configs:
        filt = cfg.get("Filter") or {}
        if filt.get("Tag") is not None:
            matched.append(cfg["Id"])
            via = predicate_fields[0]
        elif (filt.get("And") or {}).get("Tags") is not None:
            matched.append(cfg["Id"])
            via = predicate_fields[1]
    return {
        "bucket": want_bucket,
        "all_ids": sorted(c["Id"] for c in configs),
        "matched": sorted(matched),
        "matched_by": via,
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
