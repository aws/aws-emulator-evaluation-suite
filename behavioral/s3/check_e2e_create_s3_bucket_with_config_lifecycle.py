"""e2e-create-s3-bucket-with-config-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-create-s3-bucket-with-config-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service. cloudformation is the INFRASTRUCTURE of the replay (the
#: deploy/destroy front end), not what is under test.
SERVICES = ["s3"]

#: No setup (the task seeds nothing) and no pre_invoke (the task ships no such hook); the task's
#: post_invoke hook, which the scenario reset runs account-wide, is replayed.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-neighbour-estate" / "template.json"

#: One bucket plus its policy; CREATE_COMPLETE in well under a minute. Sized for API throttling.
_STACK_DEADLINE_S = 600
#: S3 sub-resource reads and ListBuckets are eventually consistent after a write or a delete.
_CONSISTENCY_DEADLINE_S = 120


class _Trajectory:
    """The fixed solve sequence as SDK operations; the scenario's aws CLI argv is kept for reference
    and never executed. The bucket name is minted per run."""

    OPS = (
        ("s3", "CreateBucket"),
        ("s3", "PutPublicAccessBlock"),
        ("s3", "PutBucketEncryption"),
        ("s3", "PutBucketVersioning"),
        ("s3", "PutBucketTagging"),
    )
    PUBLIC_ACCESS_BLOCK = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    SSE = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
    TAGS = (
        ("Environment", "Testing"),
        ("Purpose", "AIOperations"),
        ("Owner", "AITeam"),
        ("Project", "AITesting"),
    )
    ARGV = (
        "aws s3api create-bucket --bucket $BUCKET --region $REGION",
        "aws s3api put-public-access-block --bucket $BUCKET --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        "aws s3api put-bucket-encryption --bucket $BUCKET --server-side-encryption-configuration "
        "<one AES256 default rule>",
        "aws s3api put-bucket-versioning --bucket $BUCKET --versioning-configuration Status=Enabled",
        "aws s3api put-bucket-tagging --bucket $BUCKET --tagging <the four task tags>",
        "printf '{\"S3BucketName\": \"%s\"}' $BUCKET > agent-output.json",
    )


@tags("axis:happy-path", "cap:c3", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """The create-bucket-with-config task replays deploy to destroy: the solved bucket passes the
    task's checks, post_invoke run twice deletes only it and converges, a neighbour estate bucket
    keeps every sub-resource, and the token-scoped bucket inventory returns to the estate."""
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer on this target, and this lifecycle's deploy and destroy "
        "phases are CloudFormation; the missing tool is cloudformation"
    )
    s3 = ctx.client("s3")
    trajectory = _Trajectory
    tok = ctx.unique_name("sim2real-s3cfg-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        # The task shares the account with other tasks' estates, so one estate bucket stands in as
        # the neighbour the restore must not touch.
        est = _deploy_estate(ctx, tok)
        neighbour = est["bucket"]
        assert neighbour == est["requested"], (
            f"the stack output names bucket {neighbour!r}, the parameter asked for "
            f"{est['requested']!r}"
        )
        # The estate as deployed: every sub-resource the template declared, read back through S3.
        baseline = _poll(lambda: _snapshot(ctx, neighbour),
                         lambda snap: snap["versioning"] == "Enabled",
                         deadline_s=_CONSISTENCY_DEADLINE_S,
                         what=f"estate bucket {neighbour} reports versioning Enabled")
        declared = {k: v for k, v in baseline.items() if k != "tags"}
        assert declared == {
            "versioning": "Enabled",
            "sse": ["AES256"],
            "public_access_block": trajectory.PUBLIC_ACCESS_BLOCK,
            "policy_sids": ["DenyInsecureTransport"],
            "object_versions": 0,
        }, f"the deployed estate bucket reads {baseline!r}"
        # CloudFormation propagates the stack-level tag AND stamps its own aws:cloudformation:*
        # system tags onto the bucket; both are part of the estate the restore must preserve.
        user_tags = {k: v for k, v in baseline["tags"].items() if not k.startswith("aws:")}
        assert user_tags == {"sim2real": "create-s3-bucket-with-config"}, (
            f"the estate bucket carries user tags {user_tags!r}"
        )
        assert (baseline["tags"].get("aws:cloudformation:stack-name"),
                baseline["tags"].get("aws:cloudformation:logical-id")) == (est["stack"],
                                                                           "EstateBucket"), (
            f"the estate bucket's CloudFormation system tags are {baseline['tags']!r}"
        )
        assert _token_buckets(ctx, tok) == [neighbour], (
            f"before solve the account lists {_token_buckets(ctx, tok)!r} under the run token, "
            f"expected only the estate bucket {neighbour!r}"
        )

    with j.phase("solve"):
        agent_bucket = f"{tok}-agent"
        made = {"bucket": None}
        ctx.on_cleanup(lambda: _teardown_net(ctx, made))  # BEFORE the bucket is created
        fired, agent_output = _solve(ctx, agent_bucket, made, trajectory)
        # The scenario's verifier, run as it runs: every criterion reads the bucket the AGENT named.
        named = agent_output["S3BucketName"]
        s3.head_bucket(Bucket=named)
        # us-east-1 literal: GetBucketLocation answers a null LocationConstraint for that region.
        loc = s3.get_bucket_location(Bucket=named).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"the solved bucket is in {loc!r}, expected {ctx.region!r}"
        solved = _poll(lambda: _snapshot(ctx, named),
                       lambda snap: snap["versioning"] == "Enabled",
                       deadline_s=_CONSISTENCY_DEADLINE_S,
                       what=f"solved bucket {named} reports versioning Enabled")
        assert all(solved["public_access_block"].get(k) for k in trajectory.PUBLIC_ACCESS_BLOCK), (
            f"verifier public_access_blocked fails: {solved['public_access_block']!r}"
        )
        assert "AES256" in solved["sse"], f"verifier encryption_aes256 fails: {solved['sse']!r}"
        assert all(solved["tags"].get(k) == v for k, v in trajectory.TAGS), (
            f"verifier tags_correct fails: {solved['tags']!r}"
        )
        # The two buckets are independent: the solve configured its own bucket and nothing else.
        assert _snapshot(ctx, neighbour) == baseline, (
            f"solving the task changed the estate bucket: {_snapshot(ctx, neighbour)!r}"
        )
        inventory = _poll(lambda: _token_buckets(ctx, tok),
                          lambda names: agent_bucket in names,
                          deadline_s=_CONSISTENCY_DEADLINE_S,
                          what=f"ListBuckets shows {agent_bucket}")
        assert inventory == sorted([neighbour, agent_bucket]), (
            f"after solve the account lists {inventory!r} under the run token"
        )

    with j.phase("post_invoke"):
        # Reimplements the scenario's post_invoke.py as it RUNS: find the bucket through the agent's
        # output, delete every version and delete marker, delete the bucket, collect errors and
        # never raise. Run TWICE: the scenario reset reruns it, and the second pass must converge.
        first = _post_invoke(ctx, agent_output)
        assert first == {"bucket": agent_bucket, "removed": 0, "errors": []}, (
            f"the first post_invoke pass reported {first!r}"
        )
        # ListObjectVersions answers NoSuchBucket for a deleted bucket without the lag head_bucket
        # shows, so it is the absence observable; polled anyway, to a bounded deadline.
        code, message = _poll(
            lambda: _absent_error(lambda: s3.list_object_versions(Bucket=agent_bucket)),
            lambda c: c[0] != _SUCCEEDED, deadline_s=_CONSISTENCY_DEADLINE_S,
            what=f"{agent_bucket} answers ListObjectVersions with an error")
        assert code == "NoSuchBucket", (
            f"after post_invoke the agent's bucket answers ListObjectVersions with {code!r}"
        )
        assert message == "The specified bucket does not exist", (
            f"NoSuchBucket must carry S3's own message; got {message!r}"
        )
        second = _post_invoke(ctx, agent_output)
        assert second == {"bucket": agent_bucket, "removed": 0, "errors": ["NoSuchBucket"]}, (
            f"the second post_invoke pass did not converge to a recorded NoSuchBucket: {second!r}"
        )
        # The restore is scoped by name: the estate it runs beside keeps every sub-resource.
        after = _snapshot(ctx, neighbour)
        assert after == baseline, (
            f"post_invoke changed the estate bucket it never named: {after!r} != {baseline!r}"
        )

    with j.phase("cleanup"):
        # The scenario's cleanup is cdk destroy plus a diff of the account inventory against the
        # deployed estate. Graded here: the inventory under
        # the run token has returned to exactly the estate. Emptying the neighbour is COSMETIC: it
        # was never written, so destroy does not depend on it.
        inventory = _poll(lambda: _token_buckets(ctx, tok),
                          lambda names: agent_bucket not in names,
                          deadline_s=_CONSISTENCY_DEADLINE_S,
                          what=f"ListBuckets drops {agent_bucket}")
        assert inventory == [neighbour], (
            f"the sweep's inventory under the run token is {inventory!r}, expected exactly the "
            f"estate bucket {neighbour!r}"
        )
        assert _empty(ctx, neighbour) == 0, "cleanup left object versions in the estate bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, through the stack NAME (the StackId form keeps
        # describing DELETE_COMPLETE resources). Bucket absence is not promptly assertable.
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, bucket: str, made: dict, trajectory) -> tuple:
    """Replay the fixed call sequence; return (the ops fired, the output contract)."""
    s3 = ctx.client("s3")
    fired: list = []

    def op(name: str) -> None:
        if ("s3", name) not in fired:
            fired.append(("s3", name))

    kwargs: dict = {"Bucket": bucket}
    # us-east-1 literal: that region refuses an explicit LocationConstraint; all others require it.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    op("CreateBucket")
    s3.create_bucket(**kwargs)
    made["bucket"] = bucket
    op("PutPublicAccessBlock")
    s3.put_public_access_block(Bucket=bucket,
                               PublicAccessBlockConfiguration=dict(trajectory.PUBLIC_ACCESS_BLOCK))
    op("PutBucketEncryption")
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration=json.loads(json.dumps(trajectory.SSE)))
    op("PutBucketVersioning")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    op("PutBucketTagging")
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in trajectory.TAGS]})
    # The output contract the verifier and the post_invoke both read, round-tripped through JSON
    # exactly as the file on disk would be.
    agent_output = json.loads(json.dumps({"S3BucketName": bucket}))
    return tuple(fired), agent_output


def _post_invoke(ctx, agent_output: dict) -> dict:
    """The scenario's post_invoke, as it RUNS: one try block, errors collected, never raised."""
    bucket = agent_output.get("S3BucketName", "")
    result = {"bucket": bucket, "removed": 0, "errors": []}
    if not bucket:
        return result
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                result["removed"] += len(objs)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        result["errors"].append(exc.response["Error"]["Code"])
    return result


def _snapshot(ctx, bucket: str) -> dict:
    """Every sub-resource the estate declares, normalised so two reads compare with ==."""
    s3 = ctx.client("s3")
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    return {
        "versioning": s3.get_bucket_versioning(Bucket=bucket).get("Status"),
        "sse": sorted(r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm", "")
                      for r in rules),
        "public_access_block": s3.get_public_access_block(
            Bucket=bucket)["PublicAccessBlockConfiguration"],
        "tags": {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]},
        "policy_sids": _policy_sids(ctx, bucket),
        "object_versions": _versions(ctx, bucket),
    }


def _policy_sids(ctx, bucket: str) -> list:
    """The bucket policy's statement ids; [] when the bucket carries no policy at all."""
    try:
        doc = json.loads(ctx.client("s3").get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return []
        raise
    return sorted(st.get("Sid", "") for st in doc["Statement"])


def _versions(ctx, bucket: str) -> int:
    total = 0
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        total += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return total


def _token_buckets(ctx, tok: str) -> list:
    """Every bucket in the account whose name carries this run's token, across ListBuckets pages."""
    s3 = ctx.client("s3")
    names: list = []
    kwargs: dict = {}
    while True:
        page = s3.list_buckets(**kwargs)
        names.extend(b["Name"] for b in page.get("Buckets") or [] if b["Name"].startswith(tok))
        token = page.get("ContinuationToken")
        if not token:
            return sorted(names)
        kwargs = {"ContinuationToken": token}


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (0 once gone).

    NoSuchBucket is NOT a failure: this also runs from the on_cleanup net after the bucket is gone.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return _versions(ctx, bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc


def _teardown_net(ctx, made: dict) -> None:
    """The on_cleanup slot for the agent's bucket: idempotent; a leak raises."""
    bucket = made.get("bucket")
    if not bucket:
        return
    left = _empty(ctx, bucket)
    if left != 0:
        raise RuntimeError(f"{bucket} still holds {left} version(s)/marker(s)")
    try:
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"bucket {bucket}: {exc}") from exc


def _deploy_estate(ctx, tok: str) -> dict:
    """Apply the template; the delete is registered BEFORE the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = f"{tok}-stack"
    bucket = f"{tok}-estate"
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by recorded state: a repeat call returns the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(ctx, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       deadline_s=_STACK_DEADLINE_S, interval_s=5.0, what=f"stack {stack} deleted")
        state["deleted"] = 0 if status == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        _empty(ctx, bucket)  # a check killed mid-solve may leave nothing here
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
            if "NoSuchBucket" not in str(exc):
                raise RuntimeError(f"stack {stack} delete raised {type(exc).__name__}: {exc}") from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
                     Tags=[{"Key": "sim2real", "Value": "create-s3-bucket-with-config"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   deadline_s=_STACK_DEADLINE_S, interval_s=5.0,
                   what=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("EstateBucketName", ""), "requested": bucket,
            "destroy": _delete}


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The phase rides in the
    exception MESSAGE; an AssertionError stays an AssertionError (graded MISMATCH)."""

    def __init__(self, phases: tuple) -> None:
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


def _poll(probe, done, *, deadline_s, interval_s=2.0, what="condition"):
    """probe() until done(result); return the result, or fail naming the last observation."""
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last saw {last!r}")
        time.sleep(interval_s)


_SUCCEEDED = "<succeeded>"


def _absent_error(fn) -> tuple:
    """(code, message) of the error fn() raises, or (_SUCCEEDED, "") when it SUCCEEDS — for
    asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""


def _cloudformation_unavailable(ctx) -> bool:
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - the endpoint does not answer at all
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
