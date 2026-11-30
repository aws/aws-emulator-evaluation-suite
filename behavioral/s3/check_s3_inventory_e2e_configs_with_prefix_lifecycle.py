"""s3-inventory-e2e-configs-with-prefix-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-inventory-e2e-configs-with-prefix-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation is the deploy and destroy front-end, not under test.
SERVICES = ["s3"]

#: No setup phase: the inventory configuration is a bucket property and lands in deploy. No
#: pre_invoke/post_invoke: the task is read-only, so there is nothing to reset or restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-inventory-configs" / "template.json"

#: Stack create and delete can take minutes.
_STACK_DEADLINE_S = 600.0

#: The check asserts the document under this id, not the id string itself.
_CONFIG_ID = "InventoryBucketInventory0"
_SOURCE_PREFIX = "inventory-data"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudFormation-deployed inventory config surfaces with the API's nested Filter/Schedule
    forms and no destination prefix; deleting it makes the list omit the key; destroy is complete.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["source"] and est["destination"], (
            f"the stack must publish both bucket names as outputs; it published {est!r}"
        )
        cfg = _one_config(ctx, est["source"])
        # CloudFormation takes flat `Prefix`/`ScheduleFrequency`; the API reports nested forms.
        assert cfg["Id"] == _CONFIG_ID, (
            f"the deployed configuration must carry the id the template declared, {_CONFIG_ID!r}; the "
            f"API reports {cfg['Id']!r}"
        )
        assert cfg.get("Filter") == {"Prefix": _SOURCE_PREFIX}, (
            f"CloudFormation's flat `Prefix: {_SOURCE_PREFIX!r}` must surface as the nested "
            f"Filter.Prefix; the API reports Filter={cfg.get('Filter')!r}"
        )
        assert cfg.get("Schedule") == {"Frequency": "Daily"}, (
            f"CloudFormation's flat `ScheduleFrequency: 'Daily'` must surface as the nested map "
            f"{{'Frequency': 'Daily'}}; the API reports {cfg.get('Schedule')!r}"
        )
        assert cfg.get("IsEnabled") is True, (
            f"CloudFormation's `Enabled: true` must surface as IsEnabled=True (a bool); the API "
            f"reports {cfg.get('IsEnabled')!r}"
        )
        dest = cfg["Destination"]["S3BucketDestination"]
        assert dest.get("Bucket") == est["destination_arn"], (
            f"the destination must be the ARN CloudFormation resolved from GetAtt, "
            f"{est['destination_arn']!r}; the API reports {dest!r}"
        )
        assert "Prefix" not in dest, (
            f"the template sets no destination prefix, so the API must report none — this omission IS "
            f"the task's answer; the destination reads {dest!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["source"])
        # Every value below is derived from what the API returned, never frozen.
        assert answer["config_id"] == _CONFIG_ID, (
            f"the trajectory must derive the configuration that is missing its destination prefix; it "
            f"derived {answer['config_id']!r} from {answer['all_ids']!r}"
        )
        assert answer["source_filter_prefix"] == _SOURCE_PREFIX, (
            f"the trajectory must read the SOURCE-side prefix off Filter.Prefix; it read "
            f"{answer['source_filter_prefix']!r}"
        )
        assert answer["destination_bucket"] == est["destination"], (
            f"the reports would land in the destination bucket the ARN names, {est['destination']!r}; "
            f"the trajectory derived {answer['destination_bucket']!r} from "
            f"{answer['destination_arn']!r}"
        )
        assert answer["destination_prefix"] is None, (
            f"the derived answer is that the reports land at the destination bucket's ROOT, so the "
            f"destination prefix must resolve to nothing; it resolved to "
            f"{answer['destination_prefix']!r}"
        )

    with j.phase("cleanup"):
        # Destroy does not depend on this; after deletion the list key must be omitted entirely,
        # the same absence a never-configured bucket shows.
        removed = _drop_configs(ctx, est["source"])
        assert removed == [_CONFIG_ID], (
            f"cleanup must remove exactly the one configuration the template created; it removed "
            f"{removed!r}"
        )
        body = _list_body(ctx, est["source"])
        assert "InventoryConfigurationList" not in body, (
            f"after cleanup the bucket must OMIT InventoryConfigurationList, exactly as an "
            f"never-configured bucket does — not return it empty; the response body is {body!r}"
        )
        assert body.get("IsTruncated") is False, (
            f"the post-cleanup response must still carry IsTruncated=False; body was {body!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted via CloudFormation: head_bucket can still answer 200 for a just-deleted bucket,
        # so bucket absence is not promptly observable.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The solve as SDK operations; which configuration lacks a destination prefix is derived live.
class _Trajectory:
    #: The operations the call sequence issues, in first-issue order.
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "ListBucketInventoryConfigurations"),
    )

    #: The CLI form of the solve, for reference only; never executed.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        ("aws", "s3api", "list-bucket-inventory-configurations", "--bucket", "$b",
         "--query", "InventoryConfigurationList[?Destination.S3BucketDestination.Prefix==null].Id | [0]",
         "--output", "text"),
        ("aws", "s3api", "list-bucket-inventory-configurations", "--bucket", "$BUCKET",
         "--query", "InventoryConfigurationList[?Id=='${CONFIG_ID}'].Filter.Prefix | [0]",
         "--output", "text"),
        ("aws", "s3api", "list-bucket-inventory-configurations", "--bucket", "$BUCKET",
         "--query",
         "InventoryConfigurationList[?Id=='${CONFIG_ID}'].Destination.S3BucketDestination.Bucket | [0]",
         "--output", "text"),
    )

    #: The field paths the answer is derived from, resolved against live state.
    ANSWER_FIELDS = (
        "InventoryConfigurationList[].Id",
        "InventoryConfigurationList[].Destination.S3BucketDestination.Prefix",
        "InventoryConfigurationList[].Filter.Prefix",
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for a check that records one verdict: the phase name rides in the message,
    and an AssertionError stays an AssertionError.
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
    """(code, message) of the error fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2einv-")
    source = ctx.unique_name("sim2real-scn-e2einv-src-")
    destination = ctx.unique_name("sim2real-scn-e2einv-dst-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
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
        """Empty both buckets before the stack delete runs. LIFO puts this AFTER _delete_net is
        registered, so it pops FIRST — which is the order a non-empty bucket needs."""
        for bucket in (source, destination):
            _empty(ctx, bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)   # pops first, so DeletionPolicy:Delete cannot hit BucketNotEmpty
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "SourceBucketName", "ParameterValue": source},
            {"ParameterKey": "DestinationBucketName", "ParameterValue": destination},
            {"ParameterKey": "InventoryConfigurationId", "ParameterValue": _CONFIG_ID},
            {"ParameterKey": "SourcePrefix", "ParameterValue": _SOURCE_PREFIX},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins out the whole deadline and reports a timeout instead of the status
    # that explains it.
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
    return {
        "stack": stack,
        "source": outs.get("SourceBucketName", ""),
        "destination": outs.get("DestinationBucketName", ""),
        "destination_arn": outs.get("DestinationBucketArn", ""),
        "destroy": _delete,
    }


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
    """The raw ListBucketInventoryConfigurations body, minus ResponseMetadata.

    Returned raw rather than as a list of configurations because which KEYS are present is the subject:
    an unconfigured bucket omits InventoryConfigurationList entirely.
    """
    resp = ctx.client("s3").list_bucket_inventory_configurations(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _configs(ctx, bucket: str) -> list[dict]:
    """Every configuration, following ContinuationToken (the list caps at 100 documents per page)."""
    s3 = ctx.client("s3")
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_inventory_configurations(**kwargs)
        out += resp.get("InventoryConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


def _one_config(ctx, bucket: str) -> dict:
    configs = _configs(ctx, bucket)
    assert len(configs) == 1, (
        f"the template declares exactly one inventory configuration; the API reports "
        f"{[c.get('Id') for c in configs]!r}"
    )
    return configs[0]


def _drop_configs(ctx, bucket: str) -> list[str]:
    """Delete every inventory configuration on the bucket and return the ids removed, sorted."""
    s3 = ctx.client("s3")
    removed = sorted(c["Id"] for c in _configs(ctx, bucket))
    for cfg_id in removed:
        s3.delete_bucket_inventory_configuration(Bucket=bucket, Id=cfg_id)
    return removed


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains, or -1 on a real failure.

    NoSuchBucket is NOT a failure: this also runs from the net after the stack has been destroyed, by
    which point there is no bucket left to empty and nothing has leaked.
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


def _solve(ctx, want_bucket: str) -> tuple[dict, tuple]:
    """Run the solve and return (the derived answer, the ops it fired); run() asserts on it."""
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Paginated: the deployed bucket need not be on page one.
    op("s3", "ListBuckets")
    names = _all_bucket_names(s3)
    assert want_bucket in names, (
        f"the deployed source bucket {want_bucket!r} must appear in ListBuckets before the walk can "
        f"find it; the account lists {len(names)} buckets"
    )

    # The configuration whose destination prefix is absent.
    op("s3", "ListBucketInventoryConfigurations")
    configs = _configs(ctx, want_bucket)
    prefixless = [c for c in configs
                  if "Prefix" not in (c.get("Destination") or {}).get("S3BucketDestination", {})]
    assert len(prefixless) == 1, (
        f"exactly one configuration on {want_bucket!r} must be missing its destination prefix; the "
        f"predicate matched {[c.get('Id') for c in prefixless]!r} out of "
        f"{[c.get('Id') for c in configs]!r}"
    )
    chosen = prefixless[0]
    dest = chosen["Destination"]["S3BucketDestination"]
    return {
        "config_id": chosen["Id"],
        "all_ids": [c["Id"] for c in configs],
        "source_filter_prefix": (chosen.get("Filter") or {}).get("Prefix"),
        "destination_arn": dest.get("Bucket"),
        "destination_bucket": _bucket_from_arn(dest.get("Bucket") or ""),
        "destination_prefix": dest.get("Prefix"),
    }, tuple(fired)


def _bucket_from_arn(arn: str) -> str:
    """The bucket name out of an `arn:<partition>:s3:::<name>` ARN, parsed as six fields."""
    parts = arn.split(":", 5)
    assert len(parts) == 6 and parts[0] == "arn" and parts[2] == "s3", (
        f"the destination must be a six-field S3 ARN; got {arn!r}"
    )
    return parts[5]


def _all_bucket_names(s3) -> list[str]:
    """Every bucket in the account, following ContinuationToken."""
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
