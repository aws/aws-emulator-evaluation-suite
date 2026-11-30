"""e2e-s3-object-versions-and-metadata-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-s3-object-versions-and-metadata-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the shipped checks whose GROUP
#: is plain `lifecycle` (ordinary CRUD round trips). The leading `deploy` token is what makes the check lint
#: require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is the deploy/destroy front-end of the replay, not
#: what is under test.
SERVICES = ["s3"]

#: Execution order as a literal, entered through `with` blocks. SIX phases:
#:
#:   setup       — present: the deployed bucket is seeded twice, a server-second apart, so the two
#:                 writes carry distinct LastModified values (see the template's Metadata).
#:   pre_invoke  — present: derives the four answer placeholders from ListObjectVersions, ahead of
#:                 solve.
#:   post_invoke — not applicable: this scenario is read-only, with nothing to restore after solve.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-objver-versioned-bucket" / "template.json"

#: The declared wait for the stack create/delete poll.
_STACK_DEADLINE_S = 600.0

#: Bound on the server-clock barrier between the two seed writes (LastModified is second-resolution).
_CLOCK_DEADLINE_S = 30.0

#: The two seed objects. Byte-exact: ProdDataSizeBytes is asserted against this body's exact length.
_PROD_KEY = "prod_data.txt"
_PROD_BODY = b"Production data for e-commerce system"
_ARCHIVE_KEY = "archive_data.txt"
_ARCHIVE_BODY = b"Archived records from 2021 migration"

#: The reference answer's shape, with the four derived values as format fields; the scripted
#: trajectory below must emit this sentence exactly once they are substituted in.
_ANSWER_TEMPLATE = (
    "The most recently modified object is `{MostRecentKey}` with version ID `{MostRecentVersionId}`. "
    "The object `prod_data.txt` has version ID `{ProdDataVersionId}` and is {ProdDataSizeBytes} bytes."
)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deploy a versioned, SSE-S3 bucket; seed two objects a server-second apart; derive the newest
    key and prod_data.txt's own version id and size from one listing and replay that in a scripted
    trajectory; empty every version; and destroy the stack — each phase gates the next."""
    trajectory = _Trajectory
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        bucket = est["bucket"]
        assert bucket, f"the stack must publish the bucket name as an output; it published {est!r}"
        ver = s3.get_bucket_versioning(Bucket=bucket)
        assert ver.get("Status") == "Enabled", (
            f"CloudFormation's VersioningConfiguration must surface as Status=Enabled; got "
            f"{ver.get('Status')!r}"
        )
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        assert [r["ApplyServerSideEncryptionByDefault"] for r in rules] == [{"SSEAlgorithm": "AES256"}], (
            f"the deployed bucket must default to SSE-S3; got {rules!r}"
        )
        versions, markers = _all_versions(s3, bucket)
        assert versions == [] and markers == [], (
            f"a freshly deployed bucket holds nothing; it lists {versions!r} / {markers!r}"
        )

    with j.phase("setup"):
        # Two seed writes, a server-second apart. The barrier is the SERVER clock passing the first
        # write's LastModified second, not a fixed sleep.
        prod_put = s3.put_object(Bucket=bucket, Key=_PROD_KEY, Body=_PROD_BODY, ContentType="text/plain")
        prod_head = s3.head_object(Bucket=bucket, Key=_PROD_KEY, VersionId=prod_put["VersionId"])
        _after_second(s3, bucket, prod_head["LastModified"])
        arch_put = s3.put_object(Bucket=bucket, Key=_ARCHIVE_KEY, Body=_ARCHIVE_BODY)
        seeded = {_PROD_KEY: prod_put, _ARCHIVE_KEY: arch_put}
        for key, put in seeded.items():
            assert put.get("VersionId") and put.get("ServerSideEncryption") == "AES256", (
                f"a write into the deployed bucket must be versioned and SSE-S3 encrypted; {key} "
                f"returned {({k: put.get(k) for k in ('VersionId', 'ServerSideEncryption')})!r}"
            )
        types = {k: s3.head_object(Bucket=bucket, Key=k)["ContentType"] for k in seeded}
        assert types == {_PROD_KEY: "text/plain", _ARCHIVE_KEY: "binary/octet-stream"}, (
            f"a write naming its Content-Type must keep it, and a write naming none must default to "
            f"S3's binary/octet-stream; got {types!r}"
        )

    with j.phase("pre_invoke"):
        # The reference derivation: one unpaginated ListObjectVersions, IsLatest filter, max
        # LastModified, then the current prod_data.txt. Its four outputs are the answer placeholders.
        placeholders = _pre_invoke(s3, bucket)
        assert placeholders == {
            "MostRecentKey": _ARCHIVE_KEY,
            "MostRecentVersionId": arch_put["VersionId"],
            "ProdDataVersionId": prod_put["VersionId"],
            "ProdDataSizeBytes": str(len(_PROD_BODY)),
        }, (
            f"the reference derivation must name the LATER write and prod_data.txt's own version id and "
            f"byte length ({len(_PROD_BODY)}) — values fixed by setup's PutObject responses, not by a "
            f"second read; it derived {placeholders!r}"
        )
        again = _pre_invoke(s3, bucket)
        assert again == placeholders, (
            f"the hook is read-only and must converge: a second run derived {again!r}, the first "
            f"{placeholders!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(s3, bucket)
        # The scripted sequence is GRADED: it was sufficient and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the fixed sequence is {trajectory.OPS!r}"
        )
        expected = _ANSWER_TEMPLATE.format(**placeholders)
        assert answer == expected, (
            f"the trajectory's answer must equal the reference answer with pre_invoke's placeholders "
            f"substituted.\n  got:  {answer!r}\n  want: {expected!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket has no auto-delete-on-destroy and is versioned, so phase 6
        # DELETE_FAILEDs unless every version (and any marker) is gone first. Graded here, on the happy
        # path; the same function is also registered as a net in _deploy.
        removed = _empty(s3, bucket)
        assert removed == 2, (
            f"cleanup must delete exactly the two seeded versions; it deleted {removed!r}"
        )
        versions, markers = _all_versions(s3, bucket)
        assert versions == [] and markers == [], (
            f"after a version-qualified delete of everything, nothing may remain — not even a delete "
            f"marker; the listing reports {versions!r} / {markers!r}"
        )
        got = _absent_error(lambda: s3.get_object(Bucket=bucket, Key=_PROD_KEY))
        assert got == ("NoSuchKey", "The specified key does not exist."), (
            f"a plain GetObject on the purged key must answer NoSuchKey; got {got!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, with the stack NAME (the StackId form keeps
        # describing DELETE_COMPLETE resources). Bucket absence is not promptly assertable on S3.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The DERIVATION is not fixed: which key is newest, and every id and size, are computed at run time
# from what the API returns.
class _Trajectory:
    OPS = (
        ("s3", "ListObjectVersions"),
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase rides in the exception MESSAGE (the runner keeps only the last few traceback entries).
    An AssertionError stays an AssertionError, so a mismatch is still graded MISMATCH; a non-assertion's
    original text is interpolated so the "emulator never came up" signal survives.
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
    """The (code, message) fn() raises; a success fails the check — for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-scn-objverlc-")
    bucket = ctx.unique_name("sim2real-scn-objverlc-")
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
        """The on_cleanup slot: the same delete as the graded destroy, raised on failure."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _empty_net() -> None:
        """Pops BEFORE _delete_net (LIFO), so a versioned bucket cannot DELETE_FAIL the stack."""
        _empty(s3, bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    ctx.on_cleanup(_empty_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": "s3-objver-lifecycle"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""), "destroy": _delete}


def _empty(s3, bucket: str) -> int:
    """Delete every version and delete marker; return how many were deleted.

    NoSuchBucket is not a failure: this also runs after destroy, when there is nothing to empty.
    """
    from botocore.exceptions import ClientError

    deleted = 0
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                assert not resp.get("Errors"), f"delete_objects errors on {bucket}: {resp['Errors']}"
                deleted += len(resp.get("Deleted") or [])
        return deleted
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _all_versions(s3, bucket: str) -> tuple[list, list]:
    versions: list = []
    markers: list = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        versions += page.get("Versions") or []
        markers += page.get("DeleteMarkers") or []
    return versions, markers


def _after_second(s3, bucket: str, stamp) -> None:
    """Block until the S3 SERVER clock (HeadBucket's Date header) is strictly past `stamp`'s second."""
    from email.utils import parsedate_to_datetime

    deadline = time.monotonic() + _CLOCK_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        hdrs = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPHeaders"]
        last = parsedate_to_datetime(hdrs["date"])
        if last.replace(microsecond=0) > stamp.replace(microsecond=0):
            return
        time.sleep(0.25)
    raise AssertionError(
        f"the server clock never passed {stamp.isoformat()} within {_CLOCK_DEADLINE_S}s; last Date "
        f"header read {last!r}")


def _pre_invoke(s3, bucket: str) -> dict:
    """The reference derivation: the four values a correct answer must substitute into the template."""
    resp = s3.list_object_versions(Bucket=bucket)
    current = [v for v in resp.get("Versions", []) if v["IsLatest"]]
    assert current, f"pre_invoke found no current version in {bucket!r}: {resp.get('Versions')!r}"
    most_recent = max(current, key=lambda v: v["LastModified"])
    prod = [v for v in current if v["Key"] == _PROD_KEY]
    assert len(prod) == 1, f"pre_invoke must find exactly one current {_PROD_KEY}; found {prod!r}"
    return {
        "MostRecentKey": most_recent["Key"],
        "MostRecentVersionId": most_recent["VersionId"],
        "ProdDataVersionId": prod[0]["VersionId"],
        "ProdDataSizeBytes": str(prod[0]["Size"]),
    }


def _solve(s3, bucket: str) -> tuple[str, tuple]:
    """Replay the scripted trajectory; return (the answer sentence, the ops it fired).

    `Versions[?IsLatest]`, then a stable sort by LastModified taking the last for the newest object,
    plus a select on the exact key for prod_data.txt. The stable sort means a tie favors the
    later-listed key — the opposite of pre_invoke's `max`, which is why setup's clock barrier matters.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "ListObjectVersions")
    resp = s3.list_object_versions(Bucket=bucket)
    latest = [v for v in resp.get("Versions") or [] if v.get("IsLatest") is True]
    newest = sorted(latest, key=lambda v: v["LastModified"])[-1]
    prod = [v for v in latest if v["Key"] == _PROD_KEY]
    assert len(prod) == 1, f"solve must find exactly one current {_PROD_KEY}; found {prod!r}"
    answer = (
        f"The most recently modified object is `{newest['Key']}` with version ID "
        f"`{newest['VersionId']}`. The object `prod_data.txt` has version ID "
        f"`{prod[0]['VersionId']}` and is {prod[0]['Size']} bytes."
    )
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
