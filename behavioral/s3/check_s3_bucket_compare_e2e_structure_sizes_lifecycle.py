"""s3-bucket-compare-e2e-structure-sizes-lifecycle."""

from __future__ import annotations

import contextlib
import hashlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "s3-bucket-compare-e2e-structure-sizes-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: s3 is the subject; CloudFormation is only the deploy/destroy front-end.
SERVICES = ["s3"]

#: FIVE phases, entered through `with` blocks, never a dispatch table. `setup` uploads one object
#: per bucket directly.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-bucket-compare-pair" / "template.json"

#: The declared wait (snake_case + seconds unit so the budget reader sees it).
_STACK_DEADLINE_S = 600.0

#: The object seeded in each bucket; the folder itself comes from the stack's OUTPUTS at run time.
_LEAF = "sample.txt"
_SEED_BODY = b"Hello world!!."


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """Deploy two CFN-managed buckets and prove their lifecycle end to end: bucket properties,
    seeded objects, the derived structure/content comparison, and a purge-then-destroy teardown all
    surface through the S3 and CloudFormation APIs, not just that the stack reached CREATE_COMPLETE.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["b1"] and est["b2"] and est["b1"] != est["b2"], (
            f"the stack must publish two distinct bucket names; it published {est!r}"
        )
        assert (est["dir1"], est["dir2"]) == ("mydocuments/", "yourdocuments/"), (
            f"the stack must export the two folder names; outputs read {est['dir1']!r}, {est['dir2']!r}"
        )
        s3 = ctx.client("s3")
        for bucket in (est["b1"], est["b2"]):
            ver = s3.get_bucket_versioning(Bucket=bucket)
            assert ver.get("Status") == "Enabled", (
                f"VersioningConfiguration Enabled must surface on {bucket}; got {ver.get('Status')!r}"
            )
            rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
            algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
            assert algos == ["AES256"], f"{bucket} must default to SSE-S3; rules are {rules!r}"
            pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
            assert all(pab.get(k) is True for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                                     "BlockPublicPolicy", "RestrictPublicBuckets")), (
                f"{bucket} must block all public access; got {pab!r}"
            )
            assert "aws:SecureTransport" in s3.get_bucket_policy(Bucket=bucket)["Policy"], (
                f"{bucket}'s policy must carry the enforce-TLS condition"
            )

    with j.phase("setup"):
        # One object per bucket, under the folder the stack exports, with a text/plain type.
        seeded = {est["b1"]: est["dir1"] + _LEAF, est["b2"]: est["dir2"] + _LEAF}
        for bucket, key in seeded.items():
            s3.put_object(Bucket=bucket, Key=key, Body=_SEED_BODY, ContentType="text/plain")
        for bucket, key in seeded.items():
            listed = [o["Key"] for o in _list_all(s3, bucket)]
            assert listed == [key], f"after seeding {bucket} must list [{key!r}]; got {listed!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["b1"], est["b2"])
        # The fixed call sequence is GRADED: this sequence of calls sufficed, and nothing outside it
        # was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The DERIVATION is live -- every value is computed from the listings.
        assert (answer["dir1"], answer["dir2"]) == (est["dir1"], est["dir2"]), (
            f"the derived folders must be the exported ones {(est['dir1'], est['dir2'])!r}; the "
            f"trajectory derived {(answer['dir1'], answer['dir2'])!r}"
        )
        assert answer["structure"] == "different", (
            f"the two buckets hold different folder structures; derived {answer['structure']!r}"
        )
        assert answer["content"] == "identical", (
            f"identical bytes must compare identical by ETag and Size; derived {answer['content']!r} "
            f"from {answer['raw']!r}"
        )
        assert answer["size"] == len(_SEED_BODY) == 14, (
            f"the compared size must be the seeded 14 bytes; derived {answer['size']!r}"
        )
        assert answer["etag"] == '"' + hashlib.md5(_SEED_BODY).hexdigest() + '"', (
            f"the shared ETag must be the seed's quoted MD5; derived {answer['etag']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the carve dropped autoDeleteObjects, and both buckets are versioned, so phase 5
        # DELETE_FAILEDs unless every version and delete marker is purged here.
        for bucket in (est["b1"], est["b2"]):
            assert _purge(ctx, bucket) == 0, f"cleanup could not purge {bucket}"
            left = _versions_left(ctx, bucket)
            assert left == [], f"{bucket} must hold no version or delete marker; found {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, by stack NAME: bucket absence is not
        # promptly assertable through S3.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"it answered {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _Trajectory:
    """The fixed SDK operation sequence the solve issues.

    The derivation (folder from the first key, content verdict from ETag+Size equality) is computed live.
    """

    #: First-issue order: each bucket is listed once with the same operation.
    OPS = (("s3", "ListObjectsV2"),)

    #: The equivalent AWS CLI commands, for reference only; never executed.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-objects-v2", "--bucket", "$BUCKET1_NAME", "--region", "$REGION",
         "--query", "Contents[].[Key,Size,ETag]", "--output", "text"),
        ("aws", "s3api", "list-objects-v2", "--bucket", "$BUCKET2_NAME", "--region", "$REGION",
         "--query", "Contents[].[Key,Size,ETag]", "--output", "text"),
    )


def _solve(ctx, b1: str, b2: str) -> tuple[dict, tuple]:
    """Run the trajectory; return (the derived answer, the ops fired). Graded in run()."""
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    rows = {}
    for bucket in (b1, b2):
        op("s3", "ListObjectsV2")
        contents = _list_all(s3, bucket)
        # Cardinality FIRST: the comparison reads row 1 of each listing, so an empty one is no answer.
        assert len(contents) == 1, (
            f"{bucket} must list exactly the one seeded object; got {[c.get('Key') for c in contents]!r}"
        )
        rows[bucket] = (contents[0]["Key"], contents[0]["Size"], contents[0]["ETag"])

    (k1, s1, e1), (k2, s2, e2) = rows[b1], rows[b2]
    dir1, dir2 = k1.rsplit("/", 1)[0] + "/", k2.rsplit("/", 1)[0] + "/"
    return {
        "dir1": dir1,
        "dir2": dir2,
        "structure": "different" if dir1 != dir2 else "same",
        "content": "identical" if (e1 == e2 and s1 == s2) else "different",
        "size": s1,
        "etag": e1,
        "raw": rows,
    }, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check (rides in the message)."""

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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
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


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2ecmp-")
    b1 = ctx.unique_name("sim2real-scn-e2ecmp-a-")
    b2 = ctx.unique_name("sim2real-scn-e2ecmp-b-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy on first call."""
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
        """The on_cleanup slot: same body; raises if the stack was not actually removed."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _purge_net() -> None:
        """Purge both buckets before the stack delete; LIFO pops this FIRST."""
        for bucket in (b1, b2):
            left = _purge(ctx, bucket)
            assert left == 0, f"{bucket} must hold no version or delete marker; found {left}"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_purge_net)   # pops first, so a versioned bucket cannot hit BucketNotEmpty
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "Bucket1Name", "ParameterValue": b1},
            {"ParameterKey": "Bucket2Name", "ParameterValue": b2},
        ],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "b1": outs.get("Bucket1Name", ""),
        "b2": outs.get("Bucket2Name", ""),
        "dir1": outs.get("SubDirectory1Name", ""),
        "dir2": outs.get("SubDirectory2Name", ""),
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


def _list_all(s3, bucket: str) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(page.get("Contents") or [])
    return out


def _versions_left(ctx, bucket: str) -> list[tuple[str, str]]:
    """Every (key, version id) of any version or delete marker still in the bucket."""
    left: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        left += [(v["Key"], v["VersionId"])
                 for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
    return left


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return what remains.

    NoSuchBucket is NOT a failure: the net also runs after destroy removed the bucket. Any other
    error is a real failure and must raise, not be swallowed as a printed leak.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        left = _versions_left(ctx, bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    for i in range(0, len(left), 1000):
        s3.delete_objects(Bucket=bucket, Delete={
            "Objects": [{"Key": k, "VersionId": v} for k, v in left[i:i + 1000]]})
    return len(_versions_left(ctx, bucket))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
