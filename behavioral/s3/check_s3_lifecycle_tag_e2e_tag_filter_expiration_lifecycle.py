"""s3-lifecycle-tag-e2e-tag-filter-expiration-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-e2e-tag-filter-expiration-lifecycle"

#: Both `e2e` and `lifecycle` — the check lint's discriminator against the shipped checks whose GROUP is
#: plain `lifecycle`. The leading `deploy` token makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3"]

#: FOUR phases, each omission a measurement rather than a gap:
#:
#:   setup       — omitted. The lifecycle rule is a PROPERTY of the bucket the template creates, so it
#:                 lands in the same operation and belongs to `deploy`. scan.json's
#:                 scenario.setup_scripts is [] and this bucket has no BucketDeployment.
#:   pre_invoke  — not applicable: the task ships no pre_invoke/ hook (has_pre_invoke: false); it is
#:                 read-only introspection with nothing to reset.
#:   post_invoke — not applicable, for the same reason (has_post_invoke: false): nothing to restore.
#:
#: Recorded here AND in report.json's artifacts[].lifecycle.phases_omitted.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-lifecycle-tag-rule" / "template.json"

#: The declared wait, which lifts the suite's per-check budget past the 300 s light ceiling.
_STACK_DEADLINE_S = 600.0

#: Lifecycle configuration reads are eventually consistent; every read below polls to its condition.
_PROPAGATION_DEADLINE_S = 600.0

#: The deployed lifecycle rule.
_RULE_ID = "orders-archive-bucket-lifecycle-rule"
_TAG_KEY = "shouldDelete"
_TAG_VALUE = "true"
_DAYS = 1


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CloudFormation's flat one-entry `TagFilters` must surface as `Filter.And {Prefix: "",
    Tags: [one]}`, not `Filter.Tag` — a translation the CDK source and template never show — and
    the predicate branching on it must track the rule through deploy, read, delete and destroy.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["bucket"], f"the stack must publish the bucket name as an output; got {est!r}"
        body = _poll(
            lambda: _read(ctx, est["bucket"]),
            lambda b: bool(b.get("Rules")),
            description="the deployed lifecycle configuration is readable",
        )
        rules = body["Rules"]
        assert len(rules) == 1, f"the template declares exactly one rule; the API reports {rules!r}"
        rule = rules[0]
        assert rule.get("ID") == _RULE_ID and rule.get("Status") == "Enabled", (
            f"the rule must keep its declared Id and Enabled status; the API reports {rule!r}"
        )
        assert rule.get("Expiration") == {"Days": _DAYS}, (
            f"CloudFormation's ExpirationInDays {_DAYS} must surface as Expiration.Days; the API "
            f"reports {rule.get('Expiration')!r}"
        )
        want_filter = {"And": {"Prefix": "", "Tags": [{"Key": _TAG_KEY, "Value": _TAG_VALUE}]}}
        assert rule.get("Filter") == want_filter, (
            f"CloudFormation's flat one-entry TagFilters must surface as {want_filter!r} — an And "
            f"with an EMPTY Prefix — not as Filter.Tag; the API reports {rule.get('Filter')!r}. This "
            f"is the translation the task's predicate depends on and neither the CDK source nor the "
            f"template shows it"
        )
        assert "Prefix" not in rule, f"no legacy top-level Prefix may appear; got {rule!r}"
        assert trajectory.CFN_TO_API_TAG_FILTER["api"].startswith("Rules[].Filter.And"), (
            f"the frozen note describing the translation just asserted must still name the And "
            f"branch; it says {trajectory.CFN_TO_API_TAG_FILTER!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["bucket"], est["bucket_prefix"], trajectory.PREDICATE_FIELDS)
        # The frozen sequence is GRADED: it was sufficient and nothing outside it was
        # needed. Recording each op as it fires is what makes that falsifiable.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The derivation stays live: the answer is computed from the documents the API returned.
        assert answer["matches"] == [(est["bucket"], _RULE_ID, _TAG_KEY, _TAG_VALUE, _DAYS)], (
            f"the predicate must select exactly the deployed rule and answer its tag and "
            f"period; it selected {answer['matches']!r} out of {answer['walked']!r}"
        )
        assert answer["matched_by"] == trajectory.PREDICATE_FIELDS[1], (
            f"the match must come through the Filter.And.Tags branch, because CloudFormation wrote an "
            f"And; it matched via {answer['matched_by']!r}"
        )

    with j.phase("cleanup"):
        # NOT load-bearing for destroy: nothing in this replay writes an object, so the bucket
        # deletes with its lifecycle sub-resource attached. It is graded anyway because the reverse
        # transition is its own claim — once the configuration is deleted the bucket must REFUSE the
        # read (NoSuchLifecycleConfiguration, the branch the walk skips)
        # rather than answer an empty rule list, and the predicate must then match nothing.
        ctx.client("s3").delete_bucket_lifecycle(Bucket=est["bucket"])
        gone = _poll(
            lambda: _read(ctx, est["bucket"]),
            lambda b: "_error" in b,
            description="the deleted configuration stops being readable",
        )
        assert gone == {"_error": "NoSuchLifecycleConfiguration",
                        "_message": "The lifecycle configuration does not exist"}, (
            f"after DeleteBucketLifecycle the read must be refused NoSuchLifecycleConfiguration; got "
            f"{gone!r}"
        )
        # Polled, not read once: GetBucketLifecycleConfiguration is not monotonic on real AWS — a
        # read AFTER one that was already refused has been measured returning the deleted rule again.
        again = _poll(
            lambda: _solve(ctx, est["bucket"], est["bucket_prefix"], trajectory.PREDICATE_FIELDS)[0],
            lambda a: a["matches"] == [],
            description="the predicate stops matching the removed rule",
        )
        assert again["matches"] == [], (
            f"with the rule removed the predicate must match nothing; it matched {again['matches']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's OWN guarantee, never the data service's: bucket absence
        # is not promptly assertable through S3 (head_bucket can answer for minutes after deletion).
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"it answered {code!r}"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The solve call sequence, recorded once as SDK operations rather than executed live:
# a live model synthesising calls at run time is non-deterministic and therefore cannot be an oracle.
# The CLI argv is listed, executed by nobody (the CLI query itself is graded separately).
#
# The DERIVATION stays live: which rule carries a tag filter is computed at run time from the
# documents the API returns, because the predicate — not the answer — is what this check is about.
class _Trajectory:
    #: The operations the trajectory issues, in first-issue order. Graded with
    #: `assert fired == trajectory.OPS`: this sequence was SUFFICIENT, and nothing outside it was
    #: needed. The CLI calls GetBucketLifecycleConfiguration up to three times per matching bucket
    #: (key, value, days in separate --query invocations); one read carries all three.
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "GetBucketLifecycleConfiguration"),
    )

    #: The equivalent CLI commands; no step executes them.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        (
            "aws", "s3api", "get-bucket-lifecycle-configuration", "--bucket", "$b",
            "--query",
            "Rules[?Expiration.Days != null && (Filter.Tag != null || Filter.And.Tags != null)]"
            ".[Filter.Tag.Key, Filter.And.Tags[0].Key][0] | [?@ != null] | [0]",
            "--output", "text",
        ),
    )

    #: The predicate as a field-path pair, so the check applies it structurally rather than
    #: by re-implementing a JMESPath string. Two spellings of one fact: S3 stores a one-tag API put as
    #: the first and a CloudFormation one-tag TagFilters as the second.
    PREDICATE_FIELDS = ("Filter.Tag", "Filter.And.Tags")

    #: What CloudFormation is given versus what the S3 API reports for the same rule.
    CFN_TO_API_TAG_FILTER = {
        "cfn": "LifecycleConfiguration.Rules[].TagFilters -> a flat array of {Key, Value}",
        "api": "Rules[].Filter.And -> {Prefix: '', Tags: [{Key, Value}]} even for ONE tag",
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print(
            "  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
            flush=True,
        )
        if len(self.log) < len(self.phases):
            print(
                f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                f"(stopped in {self.cur!r})",
                flush=True,
            )


def _poll(probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=2.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _read(ctx, bucket: str) -> dict:
    """The GetBucketLifecycleConfiguration body minus metadata, or {"_error", "_message"} on a refusal."""
    from botocore.exceptions import ClientError

    try:
        resp = ctx.client("s3").get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return {"_error": exc.response["Error"]["Code"],
                "_message": exc.response["Error"].get("Message", "")}
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2elc-")
    bucket_prefix = ctx.unique_name("sim2real-scn-e2elc-b-")
    bucket = f"{bucket_prefix}-lc"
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
        """The on_cleanup slot: same body; a leak raises."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - re-raised
            raise RuntimeError(f"stack {stack} delete raised {type(exc).__name__}: {exc}") from exc
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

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
            {"ParameterKey": "LifecycleBucketName", "ParameterValue": bucket},
            {"ParameterKey": "TagFilterKey", "ParameterValue": _TAG_KEY},
            {"ParameterKey": "TagFilterValue", "ParameterValue": _TAG_VALUE},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success, so a rollback reports its status rather
    # than spinning out the whole deadline and reporting a timeout.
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
    return {"stack": stack, "bucket": outs.get("LifecycleBucketName", ""),
            "bucket_prefix": bucket_prefix, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains, or -1 on a real failure.

    NoSuchBucket is NOT a failure: this also runs from the net after the stack has been destroyed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        return sum(len(p.get("Contents") or [])
                   for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc
    return -1


def _solve(ctx, want_bucket: str, prefix: str, predicate_fields: tuple[str, ...]):
    """Replay the reference sequence and return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Step 1: enumerate buckets. Scoped by Prefix to this replay's token — the pool is
    # shared, and walking another run's buckets would make the answer depend on someone else.
    op("s3", "ListBuckets")
    names = _bucket_names(s3, prefix)
    assert names == [want_bucket], (
        f"ListBuckets scoped to {prefix!r} must return exactly the deployed bucket {want_bucket!r}; "
        f"got {names!r}"
    )

    # Step 2: read each bucket's rules and apply the predicate — an EXPIRATION rule scoped by
    # Filter.Tag or Filter.And.Tags — through the two field paths the trajectory names. A refused
    # read (no configuration) is skipped, as `2>/dev/null || continue` does.
    matches, via = [], None
    for name in names:
        op("s3", "GetBucketLifecycleConfiguration")
        body = _read(ctx, name)
        for rule in body.get("Rules") or []:
            filt = rule.get("Filter") or {}
            days = (rule.get("Expiration") or {}).get("Days")
            if days is None:
                continue
            if filt.get("Tag") is not None:
                tag, via = filt["Tag"], predicate_fields[0]
            elif (filt.get("And") or {}).get("Tags"):
                tag, via = filt["And"]["Tags"][0], predicate_fields[1]
            else:
                continue
            matches.append((name, rule.get("ID"), tag["Key"], tag["Value"], days))
    return {"walked": names, "matches": matches, "matched_by": via}, tuple(fired)


def _bucket_names(s3, prefix: str) -> list[str]:
    """Every bucket name starting with `prefix`, following ContinuationToken."""
    names: list[str] = []
    token = None
    while True:
        kwargs = {"Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return sorted(names)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
