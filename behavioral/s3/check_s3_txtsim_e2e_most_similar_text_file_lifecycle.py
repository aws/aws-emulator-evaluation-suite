"""s3-txtsim-e2e-most-similar-text-file-lifecycle."""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "s3-txtsim-e2e-most-similar-text-file-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint's marker for this shape); the leading `deploy` token makes rule
#: S6 require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is the replay's deploy/destroy front-end.
SERVICES = ["s3"]

#: Five phases, each omission a measurement:
#:   pre_invoke  — not applicable: the task ships no pre_invoke/ hook (scan: has_pre_invoke false).
#:   post_invoke — not applicable: no post_invoke/ hook; the task is read-only, nothing to restore.
#: `setup` IS declared although scan.json's scenario.setup_scripts is []: the stacks this estate is
#: carved from seed their text files through s3deploy.BucketDeployment (and one AwsCustomResource
#: putObject), which is not carvable and becomes this phase.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-txtsim-buckets" / "template.json"

#: The declared wait, read by the budget deriver (snake_case with a seconds unit).
_STACK_DEADLINE_S = 600.0

#: (template role, key, body). Bodies are the seed strings.
SEEDS = (
    ("Target", "dev_data.txt", "sample text file uploaded to S3."),
    ("Hello", "example.txt", "Hello, World!"),
    ("Docs", "mydocuments/sample.txt", "Hello world!!."),
    ("Docs", "yourdocuments/sample.txt", "Hello world!!."),
    ("Docs", "sample.csv", "Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"),
    ("Samplefile", "samplefile.txt", "Hello, this is a sample text file!"),
    ("Prod", "prod_data.txt", "Production data for e-commerce system"),
    ("Prod", "archive_data.txt", "Archived records from 2021 migration"),
)
ROLES = ("Target", "Hello", "Docs", "Samplefile", "Prod")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deploys five versioned, default-encrypted buckets from a stack, seeds their text files, and
    walks them to find which file is most similar to the target's by token overlap. Cleanup must
    empty every version before the stack can destroy the buckets, whose absence is then asserted.
    """
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    s3 = ctx.client("s3")

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert sorted(est["buckets"]) == sorted(ROLES), (
            f"the stack must output one bucket name per role {ROLES!r}; it output {est['buckets']!r}"
        )
        for role, name in est["buckets"].items():
            ver = s3.get_bucket_versioning(Bucket=name).get("Status")
            sse = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            assert (ver, sse[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]) == ("Enabled", "AES256"), (
                f"{role} bucket {name!r} must deploy versioned with SSE-S3 default encryption; it "
                f"reports versioning={ver!r}, rules={sse!r}"
            )

    with j.phase("setup"):
        # The carved BucketDeployment: upload every seed, then prove the bucket holds exactly it.
        for role, key, body in SEEDS:
            s3.put_object(Bucket=est["buckets"][role], Key=key, Body=body.encode(), ContentType="text/plain")
        for role in ROLES:
            want = sorted(k for r, k, _ in SEEDS if r == role)
            got = _keys(s3, est["buckets"][role])
            assert got == want, f"after seeding, the {role} bucket must list {want!r}; it lists {got!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["buckets"]["Target"], est["prefix"])
        # The frozen sequence was sufficient and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert (answer["target_key"], answer["target_body"]) == ("dev_data.txt", "sample text file uploaded to S3."), (
            f"the trajectory must read the target's one .txt file and its content; it derived "
            f"{(answer['target_key'], answer['target_body'])!r}"
        )
        want_candidates = sorted((est["buckets"][r], k) for r, k, _ in SEEDS if r != "Target" and k.endswith(".txt"))
        assert sorted(answer["scores"]) == want_candidates, (
            f"the walk must score every seeded candidate .txt object and nothing else; it scored "
            f"{sorted(answer['scores'])!r}"
        )
        assert (answer["best_key"], answer["best_body"]) == ("samplefile.txt", "Hello, this is a sample text file!"), (
            f"the most similar file must be samplefile.txt with its seeded content; the trajectory "
            f"derived {(answer['best_key'], answer['best_body'])!r} from scores {answer['scores']!r}"
        )
        assert abs(answer["best_score"] - 0.3) < 1e-9, (
            f"the winner shares 3 of 10 distinct tokens with the target, so must score 0.3; it "
            f"scored {answer['best_score']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the buckets are plain DeletionPolicy:Delete and versioned, so destroy
        # DELETE_FAILs unless every version is gone first.
        left = {role: _empty(ctx, name) for role, name in est["buckets"].items()}
        assert left == {role: 0 for role in ROLES}, (
            f"cleanup must leave every bucket with zero versions and delete markers; remaining {left!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r} "
            f"with {want!r}; it answered {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== supporting helpers (self-contained) =====
class _Trajectory:
    """The frozen SDK call sequence the solve step must fire, in first-issue order.

    The derivation (which file wins, and why) is NOT frozen: it is computed from the bytes read at
    run time.
    """

    OPS = (
        ("s3", "ListObjectsV2"),
        ("s3", "GetObject"),
        ("s3", "ListBuckets"),
        ("s3", "GetBucketLocation"),
    )

    #: The equivalent CLI commands, executed by nobody.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-objects-v2", "--bucket", "$TARGET_BUCKET",
         "--query", "Contents[?ends_with(Key, '.txt')]|[0].Key", "--output", "text"),
        ("aws", "s3", "cp", "s3://$TARGET_BUCKET/$TARGET_KEY", "-"),
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        ("aws", "s3api", "get-bucket-location", "--bucket", "$BUCKET",
         "--query", "LocationConstraint", "--output", "text"),
        ("aws", "s3api", "list-objects-v2", "--bucket", "$BUCKET",
         "--query", "Contents[?ends_with(Key, '.txt')].Key", "--output", "text"),
        ("aws", "s3", "cp", "s3://$BUCKET/$KEY", "$SLOT"),
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check (see lifecycle docs)."""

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
    """The (code, message) fn() raises; a success raises — for asserting an ABSENCE."""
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
    prefix = ctx.unique_name("sim2real-txtsim-")
    stack = prefix + "-stack"
    names = {role: f"{prefix}-{role.lower()}" for role in ROLES}
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        if rc != 0:
            raise RuntimeError(
                f"stack {stack} did not reach DELETE_COMPLETE in cleanup (status "
                f"{_stack_status(ctx, stack)!r})"
            )

    def _empty_net() -> None:
        """Pops BEFORE _delete_net (LIFO), so a versioned bucket is empty when the stack deletes."""
        for name in names.values():
            _empty(ctx, name)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": f"{role}BucketName", "ParameterValue": name}
                    for role, name in names.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    buckets = {k[: -len("BucketName")]: v for k, v in outs.items() if k.endswith("BucketName")}
    return {"stack": stack, "prefix": prefix, "buckets": buckets, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _keys(s3, bucket: str) -> list[str]:
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out += [o["Key"] for o in page.get("Contents") or []]
    return out


def _empty(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain.

    NoSuchBucket is not a failure: this also runs after destroy has removed the bucket.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        return sum(len(p.get("Versions") or []) + len(p.get("DeleteMarkers") or [])
                   for p in s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc


def _tokens(text: str) -> set[str]:
    """The similarity's tokenizer: lowercase, split on every non-alphanumeric run."""
    return {t for t in re.split(r"[^a-z0-9]+", text.lower()) if t}


def _jaccard(a: str, b: str) -> float:
    ta, tb = _tokens(a), _tokens(b)
    union = ta | tb
    return len(ta & tb) / len(union) if union else 0.0


def _solve(ctx, target_bucket: str, prefix: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence; return (the derived answer, the ops it fired)."""
    s3 = ctx.client("s3")
    home = ctx.region
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        if ("s3", name) not in fired:
            fired.append(("s3", name))

    op("ListObjectsV2")
    target_keys = [k for k in _keys(s3, target_bucket) if k.endswith(".txt")]
    target_key = target_keys[0] if target_keys else ""
    op("GetObject")
    target_body = s3.get_object(Bucket=target_bucket, Key=target_key)["Body"].read().decode()

    op("ListBuckets")
    names, token = [], None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            break
    scores, bodies = {}, {}
    for name in sorted(n for n in names if n.startswith(prefix + "-")):
        if name == target_bucket:
            continue
        op("GetBucketLocation")
        # GetBucketLocation's own contract: a us-east-1 bucket's constraint is null, not "us-east-1".
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
        if loc != home:
            continue
        op("ListObjectsV2")
        for key in _keys(s3, name):
            if not key.endswith(".txt"):
                continue
            op("GetObject")
            bodies[(name, key)] = s3.get_object(Bucket=name, Key=key)["Body"].read().decode()
            scores[(name, key)] = _jaccard(target_body, bodies[(name, key)])
    best = max(scores, key=lambda bk: scores[bk]) if scores else ("", "")
    return {
        "target_key": target_key, "target_body": target_body, "scores": scores,
        "best_key": best[1], "best_body": bodies.get(best, ""), "best_score": scores.get(best, -1.0),
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
