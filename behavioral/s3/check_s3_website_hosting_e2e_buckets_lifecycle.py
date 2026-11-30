"""s3-website-hosting-e2e-buckets-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-website-hosting-e2e-buckets-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint), with the leading `deploy` token that makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is the replay's deploy/destroy front-end.
SERVICES = ["s3"]

#: FOUR phases; each omission is a measurement:
#:
#:   setup       — omitted. The website configuration is a PROPERTY of the bucket the template
#:                 creates, so it lands in `deploy`; the scenario ships no setup_*.py and no
#:                 BucketDeployment on this bucket.
#:   pre_invoke  — not applicable: the task ships no pre_invoke/ hook (read-only introspection).
#:   post_invoke — not applicable: the task ships no post_invoke/ hook; nothing to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-website-hosting" / "template.json"

#: The declared wait for stack create/delete.
_STACK_DEADLINE_S = 600.0

_INDEX = {"IndexDocument": {"Suffix": "index.html"}}
_NO_WEBSITE_MESSAGE = "The specified bucket does not have a website configuration"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CloudFormation's flat `WebsiteConfiguration.IndexDocument` string must surface as the API's nested `IndexDocument.Suffix` with no other member, on a bucket BlockPublicAccess and a TLS-only policy keep non-public.
    The derivation selecting website buckets from ListBuckets and GetBucketWebsite must pick exactly this one, lose it once the configuration is deleted, and destroy must release every resource deploy created."""
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["site"] == est["base"] + "-site" and est["plain"] == est["base"] + "-plain", (
            f"the stack must publish both bucket names as outputs; it published {est!r}"
        )
        s3 = ctx.client("s3")
        site_doc = _website(s3, est["site"])
        # The IaC->API translation: CloudFormation was given a FLAT IndexDocument string.
        assert site_doc == _INDEX, (
            f"CloudFormation's `IndexDocument: index.html` must surface as exactly {_INDEX!r} with no "
            f"other website member; the API reports {site_doc!r}"
        )
        plain_err = _absent_error(lambda: s3.get_bucket_website(Bucket=est["plain"]))
        assert plain_err["Code"] == "NoSuchWebsiteConfiguration", (
            f"the plain sibling declares no website, so GetBucketWebsite must answer "
            f"NoSuchWebsiteConfiguration; it answered {plain_err['Code']!r}"
        )
        assert plain_err["Message"] == _NO_WEBSITE_MESSAGE, (
            f"NoSuchWebsiteConfiguration must carry the exact message {_NO_WEBSITE_MESSAGE!r}; got "
            f"{plain_err['Message']!r}"
        )
        status = s3.get_bucket_policy_status(Bucket=est["site"])["PolicyStatus"]
        assert status == {"IsPublic": False}, (
            f"hosting a website does not make a BLOCK_ALL bucket with a TLS-only Deny policy public; "
            f"PolicyStatus is {status!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["base"] + "-")
        # The frozen sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["candidates"] == sorted([est["site"], est["plain"]]), (
            f"the enumeration must find exactly the two deployed buckets; it found "
            f"{answer['candidates']!r}"
        )
        assert answer["hosting"] == [est["site"]], (
            f"exactly one bucket hosts a website, {est['site']!r}; the derivation selected "
            f"{answer['hosting']!r}"
        )
        assert answer["not_hosting_codes"] == {est["plain"]: "NoSuchWebsiteConfiguration"}, (
            f"the excluded bucket must be excluded for the documented reason; got "
            f"{answer['not_hosting_codes']!r}"
        )

    with j.phase("cleanup"):
        # NOT load-bearing for destroy: no object is ever written, so the carved-away autoDeleteObjects
        # has nothing to empty and the stack deletes with the website sub-resource attached. Graded
        # anyway: the reverse transition must make the SAME derivation select nothing.
        status = s3.delete_bucket_website(Bucket=est["site"])["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 204, f"DeleteBucketWebsite must answer 204; got {status!r}"
        after, _ = _solve(ctx, est["base"] + "-")
        assert after["hosting"] == [], (
            f"after the website configuration is deleted no deployed bucket hosts a website; the "
            f"derivation still selected {after['hosting']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME; bucket absence is not promptly
        # assertable through S3.
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert err["Code"] == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {err['Code']!r}"
        )
        assert err["Message"] == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must carry the exact message; got {err['Message']!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
# The fixed solve sequence: SDK operations in first-issue order, graded by
# `assert fired == trajectory.OPS`. The DERIVATION (which bucket hosts a website) is computed at
# run time, never fixed.
class _Trajectory:
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "GetBucketWebsite"),
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not in a wrapper frame: the runner keeps only the
    last few formatted traceback entries, so a frame is lost. An AssertionError stays an
    AssertionError — the runner grades those MISMATCH and everything else ERROR — and a non-assertion's
    original text is interpolated, because the "emulator never came up" signal is derived from the
    detail string.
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


def _absent_error(fn) -> dict:
    """The (Code, Message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2eweb-")
    base = ctx.unique_name("sim2real-scn-e2eweb-b-")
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
        """The on_cleanup slot: same body; raises if the stack did not reach DELETE_COMPLETE."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "WebsiteBucketName", "ParameterValue": base + "-site"},
            {"ParameterKey": "PlainBucketName", "ParameterValue": base + "-plain"},
        ],
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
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
        "base": base,
        "site": outs.get("WebsiteHostingBucketName", ""),
        "plain": outs.get("PlainBucketName", ""),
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


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _solve(ctx, prefix: str) -> tuple[dict, tuple]:
    """Replay the fixed sequence; return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Step 1: enumerate buckets, narrowed by the replay's own prefix and paginated. ListBuckets can
    # lag a fresh create, so the enumeration polls until both deployed buckets are visible.
    op("s3", "ListBuckets")
    candidates = _poll(lambda: sorted(_bucket_names_with_prefix(s3, prefix)),
                       lambda got: len(got) >= 2, timeout_s=60.0, interval_s=2.0,
                       description=f"ListBuckets shows the deployed buckets under {prefix!r}")

    # Step 2: a bucket hosts a website iff GetBucketWebsite answers with a document. Only
    # NoSuchWebsiteConfiguration means "no"; any other error is re-raised as a walk failure.
    hosting: list[str] = []
    codes: dict[str, str] = {}
    for bucket in candidates:
        op("s3", "GetBucketWebsite")
        try:
            s3.get_bucket_website(Bucket=bucket)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "NoSuchWebsiteConfiguration":
                raise
            codes[bucket] = code
            continue
        hosting.append(bucket)
    return {"candidates": candidates, "hosting": sorted(hosting), "not_hosting_codes": codes}, tuple(fired)


def _bucket_names_with_prefix(s3, prefix: str) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken."""
    names: list[str] = []
    kwargs = {"Prefix": prefix}
    while True:
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names
        kwargs["ContinuationToken"] = token


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
