"""bap-e2e-check-s-bucket-access-profiles-lifecycle."""

from __future__ import annotations

import contextlib
import datetime
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bap-e2e-check-s-bucket-access-profiles-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint's lifecycle marker); the leading `deploy` makes the check lint
#: require the deployments/ sibling this check applies.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["iam", "s3"]

#: FIVE phases. `setup` is owed because the template cannot seed test-data.json -- the object the
#: task's answer quotes -- so the setup phase uploads it. There is no `pre_invoke` or
#: `post_invoke` phase: the task is read-only, so neither is invented here.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "bucket-access-profiles" / "template.json"

#: The stack teardown poll. Over 300, so the suite's re-validation ceiling is lifted -- a deploy
#: and destroy replay genuinely needs it.
_DESTROY_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:deploy", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Deploys a bucket and two IAM profile users via CloudFormation, seeds one JSON object, then
    replays a frozen read-only sequence that must derive, from live policy and identity reads
    alone, which profile user the bucket policy authorizes and what the bucket holds; empties the versioned bucket (the stack cannot delete a non-empty one) and destroys it.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> the phase trace survives a timeout

    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        assert sorted(out) == ["BucketName", "DevProfileUserArn", "DevProfileUserName",
                               "StagingProfileUserName"], f"stack outputs are {sorted(out)!r}"
        for user in (out["DevProfileUserName"], out["StagingProfileUserName"]):
            keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
            assert [k["Status"] for k in keys] == ["Active"], (
                f"the stack gives profile user {user!r} exactly one Active access key; got {keys!r}"
            )
        ver = s3.get_bucket_versioning(Bucket=out["BucketName"]).get("Status")
        assert ver == "Enabled", f"the deployed bucket's versioning reads {ver!r}"

    with j.phase("setup"):
        # What the carved-away BucketDeployment uploads: one JSON document, timestamped at deploy.
        seed = _seed_body()
        s3.put_object(Bucket=out["BucketName"], Key=_SEED_KEY, Body=seed,
                      ContentType="application/json")
        listed = _all_versions(s3, out["BucketName"])
        assert [(v["Key"], v["IsLatest"]) for v in listed] == [(_SEED_KEY, True)], (
            f"setup seeds exactly one object version; the bucket holds {listed!r}"
        )

    with j.phase("solve"):
        snapshot = _estate_snapshot(s3, iam, est)
        answer, fired = _solve(ctx, est)
        # The frozen sequence is GRADED, not decoration.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the replay produced fields {sorted(answer)!r}, the answer needs "
            f"{sorted(trajectory.ANSWER_FIELDS)!r}"
        )
        # The derived verdicts, reconciled against what deploy declared -- never frozen values.
        assert answer["with_access"] == [out["DevProfileUserName"]], (
            f"exactly the DEV profile user has access; the replay derived {answer['with_access']!r}"
        )
        assert answer["grant_source"] == {out["DevProfileUserName"]: "bucket-policy"}, (
            f"the DEV user's access must derive from the bucket policy alone; got "
            f"{answer['grant_source']!r}"
        )
        assert answer["without_access"] == [out["StagingProfileUserName"]], (
            f"the STAGING user has no access; the replay derived {answer['without_access']!r}"
        )
        assert answer["other_users_with_access"] == [], (
            f"no other user under the stack's path has access; got "
            f"{answer['other_users_with_access']!r}"
        )
        assert answer["granted_actions"] == ["s3:GetObject", "s3:ListBucket"], (
            f"the grant's actions derived as {answer['granted_actions']!r}"
        )
        assert answer["object_key"] == _SEED_KEY and answer["content"] == json.loads(seed), (
            f"the bucket content derived as {answer['object_key']!r}: {answer['content']!r}; setup "
            f"wrote {seed!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the carved bucket is plain DeletionPolicy Delete with no autoDeleteObjects
        # custom resource, so `destroy` DELETE_FAILs unless this phase empties every version.
        after = _estate_snapshot(s3, iam, est)
        assert after == snapshot, (
            f"the estate moved across a READ-ONLY solve: {snapshot!r} -> {after!r}"
        )
        assert est["empty"]() == 0, "emptying the versioned bucket left versions behind"
        left = _all_versions(s3, out["BucketName"])
        assert left == [], f"the bucket still lists versions or markers after cleanup: {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, asserted BY NAME: the stack-id form keeps
        # describing deleted resources, and bucket absence is not promptly assertable through S3.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{got!r}) -- the delete did not release them"
        )
        gone = _absent_code(lambda: iam.get_user(UserName=out["StagingProfileUserName"]))
        assert gone == (
            "NoSuchEntity", f"The user with name {out['StagingProfileUserName']} cannot be found."
        ), f"the stack's IAM user must be gone after destroy; GetUser answered {gone!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
_SEED_KEY = "test-data.json"


# The FROZEN read-only sequence this check replays: synthesised once, verified against real AWS,
# then frozen as SDK operations (first occurrence, in order) rather than the CLI's argv shapes,
# which would also freeze the toolchain. The DERIVATIONS -- who is granted, by what, and what the
# bucket holds -- are NOT here: they are computed in _solve from the bytes read at run time.
class _Trajectory:
    OPS: tuple[tuple[str, str], ...] = (
        ("s3", "GetBucketPolicy"),
        ("s3", "ListObjectsV2"),
        ("s3", "GetObject"),
        ("iam", "ListUsers"),
        ("iam", "ListAttachedUserPolicies"),
        ("iam", "ListUserPolicies"),
        ("iam", "ListGroupsForUser"),
    )

    #: The fields the judged answer is built from; the replay asserts each, never the prose.
    ANSWER_FIELDS: tuple[str, ...] = (
        "with_access", "grant_source", "without_access", "other_users_with_access",
        "granted_actions", "object_key", "content",
    )


def _seed_body() -> bytes:
    """The scenario CDK app's `Source.jsonData('test-data.json', content)` document, timestamped at
    run time as the CDK app timestamps it at synth time."""
    return json.dumps({
        "message": "Profile access test file",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "testData": {"id": 1, "status": "active"},
    }).encode()


def _solve(ctx, est: dict) -> tuple[dict, tuple]:
    """Replay the fixed read-only sequence; return (the answer's fields, the ops fired). Returned rather than
    asserted here, so the comparison against _Trajectory.OPS is a graded assert in run()."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = est["outputs"]["BucketName"]
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "GetBucketPolicy")
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    allow_principals: dict[str, list[str]] = {}
    for st in policy.get("Statement", []):
        if st.get("Effect") != "Allow":
            continue
        principals = (st.get("Principal") or {}).get("AWS", [])
        actions = st.get("Action", [])
        for p in [principals] if isinstance(principals, str) else principals:
            allow_principals.setdefault(p, []).extend(
                [actions] if isinstance(actions, str) else actions)

    op("s3", "ListObjectsV2")
    contents = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    object_key = contents[0]["Key"] if contents else ""
    op("s3", "GetObject")
    content = json.loads(s3.get_object(Bucket=bucket, Key=object_key)["Body"].read()) \
        if object_key else None

    # "Other users" is bounded to the stack's own IAM path: the account may hold unrelated users
    # (operators included) whose access is not this estate's answer.
    op("iam", "ListUsers")
    users = [u for page in iam.get_paginator("list_users").paginate(PathPrefix=est["path"])
             for u in page["Users"]]
    with_access, without_access, source = [], [], {}
    for u in sorted(users, key=lambda u: u["UserName"]):
        name = u["UserName"]
        op("iam", "ListAttachedUserPolicies")
        attached = iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]
        op("iam", "ListUserPolicies")
        inline = iam.list_user_policies(UserName=name)["PolicyNames"]
        op("iam", "ListGroupsForUser")
        groups = iam.list_groups_for_user(UserName=name)["Groups"]
        via_resource = u["Arn"] in allow_principals
        via_identity = bool(attached or inline or groups)
        if via_resource or via_identity:
            with_access.append(name)
            source[name] = "bucket-policy" if via_resource and not via_identity else "mixed"
        else:
            without_access.append(name)

    asked = {est["outputs"]["DevProfileUserName"], est["outputs"]["StagingProfileUserName"]}
    granted = sorted({a for arn, acts in allow_principals.items()
                      if arn == est["outputs"]["DevProfileUserArn"] for a in acts})
    return {
        "with_access": [n for n in with_access if n in asked],
        "grant_source": {n: s for n, s in source.items() if n in asked},
        "without_access": [n for n in without_access if n in asked],
        "other_users_with_access": [n for n in with_access if n not in asked],
        "granted_actions": granted,
        "object_key": object_key,
        "content": content,
    }, tuple(fired)


def _estate_snapshot(s3, iam, est: dict) -> dict:
    """Everything a read-only solve must leave untouched: the policy, the object versions, and each
    profile user's identity-policy inventory."""
    bucket = est["outputs"]["BucketName"]
    users = {}
    for name in (est["outputs"]["DevProfileUserName"], est["outputs"]["StagingProfileUserName"]):
        users[name] = (
            tuple(p["PolicyArn"] for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]),
            tuple(iam.list_user_policies(UserName=name)["PolicyNames"]),
            tuple(g["GroupName"] for g in iam.list_groups_for_user(UserName=name)["Groups"]),
        )
    return {
        "policy": json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"]),
        "versions": [(v["Key"], v["VersionId"]) for v in _all_versions(s3, bucket)],
        "users": users,
    }


def _all_versions(s3, bucket: str) -> list[dict]:
    """Every object version AND delete marker, paginated."""
    rows: list[dict] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        rows.extend(page.get("Versions") or [])
        rows.extend(page.get("DeleteMarkers") or [])
    return rows


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE; an AssertionError stays an AssertionError, so a mismatch is not relabelled."""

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
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=240.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check (for asserting an ABSENCE)."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template, registering the delete BEFORE the create runs, and return outputs
    plus the two teardown steps (empty, destroy), each idempotent by state."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-bap-lc-")
    path = f"/{stack}/"
    state = {"deleted": None, "bucket": None}

    def _empty() -> int:
        """Delete every version and marker; 0 when the bucket is empty (or already gone)."""
        bucket = state["bucket"]
        if bucket is None:
            return 0
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            left = _all_versions(s3, bucket)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
                return 0  # the post-destroy net: nothing left to empty
            raise
        return 0 if not left else 1

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: empty the bucket, then destroy the stack. A failed delete raises."""
        assert _empty() == 0, f"bucket {state['bucket']} could not be emptied"
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "ProfilePath", "ParameterValue": path}],
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    state["bucket"] = outs.get("BucketName")
    return {"stack": stack, "path": path, "outputs": outs, "empty": _empty, "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
