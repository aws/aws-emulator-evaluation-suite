"""s3-pab-e2e-check-buckets-public-access-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-pab-e2e-check-buckets-public-access-lifecycle"

#: Both `e2e` and `lifecycle` — the check lint's discriminator. The leading `deploy` token makes the check lint
#: require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3"]

#: FOUR phases, each omission a measurement rather than a gap:
#:
#:   setup       — omitted. The public access block is a PROPERTY of the bucket the template creates,
#:                 so it lands in the same operation and belongs to `deploy`; scan.json's
#:                 scenario.setup_scripts is [] and the stack has no BucketDeployment on these buckets.
#:   pre_invoke  — not applicable: the task ships no pre_invoke/ hook (has_pre_invoke: false). It is
#:                 read-only introspection with nothing to reset.
#:   post_invoke — not applicable: the task ships no post_invoke/ hook (has_post_invoke: false).
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-public-access-block-audit" / "template.json"

#: The declared wait, which is what lifts the suite's per-check budget past the 300 s light ceiling.
_STACK_DEADLINE_S = 600.0

_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudFormation bucket whose block omits BlockPublicAcls must read back as an explicit
    False, never absent or all-True; the audit trajectory must then name exactly that bucket and
    member, judge the gap as not exposing anything, and the stack delete must release both buckets."""
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["partial"] and est["full"], (
            f"the stack must publish both bucket names as outputs; got {est!r}")
        s3 = ctx.client("s3")
        deployed = {b: _pab(s3, b) for b in (est["partial"], est["full"])}
        assert deployed[est["partial"]] == {
            "BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True}, (
            f"CloudFormation's three-member PublicAccessBlockConfiguration must surface with the "
            f"omitted BlockPublicAcls as an explicit False; the API reports "
            f"{deployed[est['partial']]!r}")
        assert deployed[est["full"]] == {f: True for f in _FLAGS}, (
            f"the BLOCK_ALL sibling must read all four members True; the API reports "
            f"{deployed[est['full']]!r}")
        rules = s3.get_bucket_ownership_controls(Bucket=est["partial"])["OwnershipControls"]["Rules"]
        assert [r.get("ObjectOwnership") for r in rules] == ["BucketOwnerEnforced"], (
            f"a template that declares no OwnershipControls must still yield BucketOwnerEnforced; got "
            f"{rules!r}")

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["stem"], trajectory.FLAG_ORDER)
        # The frozen sequence is GRADED: sufficient, and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        assert answer["walked"] == sorted([est["partial"], est["full"]]), (
            f"the walk must visit exactly the two deployed buckets; it visited {answer['walked']!r}")
        assert answer["deviant"] == {est["partial"]: ["BlockPublicAcls"]}, (
            f"the audit must name exactly the analytics bucket, missing exactly BlockPublicAcls; it "
            f"named {answer['deviant']!r}")
        assert answer["flags_text"] == "False\tTrue\tTrue\tTrue", (
            f"the deviant's four members, rendered in the frozen order, must read "
            f"'False<TAB>True<TAB>True<TAB>True'; got {answer['flags_text']!r}")
        assert answer["public_acl_grants"] == [] and answer["policy"] == "NoSuchBucketPolicy", (
            f"the deviant must have no visible public ACL grant and no bucket policy; got grants "
            f"{answer['public_acl_grants']!r} and policy status {answer['policy']!r}")
        assert answer["policy_message"] == "The bucket policy does not exist", (
            f"the deviant's GetBucketPolicyStatus refusal must say so; got "
            f"{answer['policy_message']!r}")
        assert answer["exposed"] is False, (
            f"with IgnorePublicAcls, BlockPublicPolicy and RestrictPublicBuckets all True the gap must "
            f"be judged NOT exposing; the derivation said {answer!r}")

    with j.phase("cleanup"):
        # NOT load-bearing for destroy: nothing in this replay writes an object, so the plain
        # DeletionPolicy:Delete buckets delete as they are. Graded anyway, because the task is
        # read-only and that is itself a claim: the solve must have changed no block, and the
        # buckets must be empty so the destroy that follows is not racing a write.
        after = {b: _pab(s3, b) for b in deployed}
        assert after == deployed, (
            f"the read-only solve must leave both blocks exactly as deployed; before {deployed!r}, "
            f"after {after!r}")
        leftover = {b: _version_count(s3, b) for b in deployed}
        assert leftover == {b: 0 for b in deployed}, (
            f"both buckets must hold no object versions before destroy; got {leftover!r}")

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's OWN guarantee, by stack NAME, never the data service's.
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}")
        expected = f"Stack with id {est['stack']} does not exist"
        assert message == expected, (
            f"CloudFormation's refusal for the deleted stack {est['stack']!r} said {message!r}, "
            f"expected {expected!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The DERIVATION stays live: which bucket deviates, which member is off and whether the gap exposes
# anything are computed at run time from the documents the API returns.
class _Trajectory:
    #: The operations the trajectory issues, in first-issue order, graded with
    #: `assert fired == trajectory.OPS`. The first two enumerate and read; the last two are the
    #: live reads that turn "does the gap expose it?" from reasoning into observation.
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "GetPublicAccessBlock"),
        ("s3", "GetBucketPolicyStatus"),
        ("s3", "GetBucketAcl"),
    )

    #: The member order the deviant's four flags are rendered in; the check grades that rendering.
    FLAG_ORDER = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError (the runner grades those MISMATCH and everything else ERROR) and a non-assertion's
    original text is interpolated, because the "emulator never came up" signal is read from it.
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


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _pab(s3, bucket: str) -> dict:
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _version_count(s3, bucket: str) -> int:
    """Object versions plus delete markers in the bucket (0 for an empty one)."""
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        n += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return n


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2epab-")
    stem = ctx.unique_name("sim2real-scn-e2epab-b-") + "-"
    partial, full = stem + "analytics", stem + "archive"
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
        """The on_cleanup slot: raises if the stack did not reach DELETE_COMPLETE."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE on cleanup")

    def _empty_net() -> None:
        """Empty both buckets before the stack delete runs (LIFO pops this first)."""
        for b in (partial, full):
            _empty(ctx, b)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)   # pops first
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "PartialBucketName", "ParameterValue": partial},
            {"ParameterKey": "FullBucketName", "ParameterValue": full},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "stem": stem, "partial": outs.get("PartialBucketName", ""),
            "full": outs.get("FullBucketName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _empty(ctx, bucket: str) -> None:
    """Delete every object version and delete marker; NoSuchBucket means nothing to empty."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _solve(ctx, stem: str, flag_order: tuple[str, ...]) -> tuple[dict, tuple]:
    """Walk the fixed sequence of read-only calls and return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Step 1: enumerate the account's buckets, paginated, then keep only this replay's own — the
    # account is shared, so another run's buckets must not enter the answer.
    op("s3", "ListBuckets")
    names: list[str] = []
    token = None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            break
    walked = sorted(n for n in names if n.startswith(stem))

    # Step 2: read each bucket's four members; anything not all-True is the deviant.
    op("s3", "GetPublicAccessBlock")
    docs = {b: _pab(s3, b) for b in walked}
    deviant = {b: [f for f in flag_order if d.get(f) is not True] for b, d in docs.items()
               if any(d.get(f) is not True for f in flag_order)}
    dev = next(iter(deviant), None)
    flags_text = "\t".join(str(docs[dev].get(f)) for f in flag_order) if dev else ""

    # Step 3: is the gap actually exposing? Read the two routes a public grant could take.
    policy = "none-read"
    policy_message = None
    grants: list[str] = []
    if dev:
        op("s3", "GetBucketPolicyStatus")
        try:
            policy = "public" if s3.get_bucket_policy_status(
                Bucket=dev)["PolicyStatus"].get("IsPublic") else "private"
        except ClientError as exc:
            policy = exc.response["Error"]["Code"]
            policy_message = exc.response["Error"].get("Message")
        op("s3", "GetBucketAcl")
        grants = sorted(g["Permission"] for g in s3.get_bucket_acl(Bucket=dev).get("Grants") or []
                        if (g.get("Grantee") or {}).get("URI") == _ALL_USERS)
    cfg = docs.get(dev, {})
    acl_route_open = bool(grants) and not cfg.get("IgnorePublicAcls")
    policy_route_open = policy == "public" and not cfg.get("RestrictPublicBuckets")
    masked = all(cfg.get(f) is True for f in flag_order[1:])
    return {
        "walked": walked,
        "deviant": deviant,
        "flags_text": flags_text,
        "public_acl_grants": grants,
        "policy": policy,
        "policy_message": policy_message,
        "exposed": (acl_route_open or policy_route_open) or not masked,
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
