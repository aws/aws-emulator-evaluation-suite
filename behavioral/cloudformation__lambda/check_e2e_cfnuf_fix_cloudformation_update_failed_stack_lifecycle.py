"""e2e-cfnuf-fix-cloudformation-update-failed-stack-lifecycle."""

from __future__ import annotations

import contextlib
import copy
import json
import re
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-cfnuf-fix-cloudformation-update-failed-stack-lifecycle"

GROUP = "deploy-e2e-lifecycle"
SERVICES = ["cloudformation", "lambda"]

PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfnuf-alias-stack" / "template.json"

#: Every stack transition observed on this template takes 5-40 s; the deadline covers the tail.
_STACK_DEADLINE_S = 600

#: The two aliases the setup phase breaks, keyed by which literal version it writes into each
#: (picked by whether the alias's FunctionName Ref names SimpleEmailService).
_ALIASES = ("SimpleEmailServiceLambdaAlias", "GetDetectorOutcomeLambdaAlias")


class _Trajectory:
    """The fixed sequence of SDK operations the diagnose-and-fix flow issues, in first-issue order."""

    OPS = (
        ("cloudformation", "DescribeStacks"),
        ("cloudformation", "DescribeStackEvents"),
        ("cloudformation", "GetTemplate"),
        ("cloudformation", "RollbackStack"),
        ("s3", "PutObject"),
        ("s3", "GetObject"),
        ("cloudformation", "UpdateStack"),
    )
    #: The failed update's version sits between the qualified ARN's last colon and " (Service".
    VERSION_RE = r":([0-9]+) \(Service"
    #: The marker the corrected redeploy writes into each function's `version` env variable.
    REDEPLOY_MARKER = "1764962362000"


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control", "cap:c3", "cap:c4")
def run(ctx) -> None:
    """Forces a Lambda alias stack idempotently into UPDATE_FAILED, diagnoses the exact missing
    versions from stack events and the stored template, rolls back, and redeploys a corrected
    template that moves both aliases to a freshly published version before teardown."""
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    traj = _Trajectory
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    prefix = ctx.unique_name("sim2real-cfnuf-e2e-")
    stack = prefix

    with j.phase("deploy"):
        est = _deploy_estate(ctx, stack, prefix)
        outs = est["outputs"]
        assert outs.get("DeploymentBucketName") == f"{prefix}-deploy", f"outputs {outs!r}"
        for lid in _ALIASES:
            assert outs.get(lid.replace("Alias", "AliasLogicalId")) == lid, f"outputs {outs!r}"
        for short, var in (("ses", "1764962361325"), ("gdo", "1764962361401")):
            conf = lam.get_function_configuration(FunctionName=f"{prefix}-{short}")
            got = (conf["MemorySize"], conf["Timeout"], conf["TracingConfig"]["Mode"],
                   conf["LoggingConfig"].get("LogGroup"), conf["Environment"]["Variables"].get("version"))
            assert got == (1024, 900, "Active", f"{prefix}-{short}-logs", var), (
                f"{short}: (memory, timeout, tracing, log group, version) round-trip as {got!r}")
            alias = lam.get_alias(FunctionName=f"{prefix}-{short}", Name="LATEST")
            assert alias["FunctionVersion"] == "1", f"{short}'s alias on {alias['FunctionVersion']!r}"

    with j.phase("setup"):
        # Rewrites each alias's FunctionVersion to a literal and updates with rollback disabled;
        # run twice to exercise its own idempotency guard (skip when already UPDATE_FAILED).
        first = _setup(ctx, stack)
        assert first == "UPDATE_FAILED", f"setup left the stack in {first!r}, not UPDATE_FAILED"
        starts = _stack_updates(ctx, stack)
        second = _setup(ctx, stack)
        assert second == "UPDATE_FAILED", f"the second setup left the stack in {second!r}"
        assert _stack_updates(ctx, stack) == starts == 1, (
            f"the second setup started another update ({_stack_updates(ctx, stack)} vs {starts}); "
            f"its guard must make it a no-op on UPDATE_FAILED")

    with j.phase("solve"):
        answer, fired = _solve(ctx, stack, outs, traj)
        assert fired == traj.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {traj.OPS!r}"
        assert answer["status"] == "UPDATE_FAILED", f"diagnosed status {answer['status']!r}"
        assert answer["from_events"] == answer["from_template"] == {
            "SimpleEmailServiceLambdaAlias": "593", "GetDetectorOutcomeLambdaAlias": "268"}, (
            f"versions derived from events {answer['from_events']!r} and from the template "
            f"{answer['from_template']!r}")
        assert answer["after_rollback"] == "UPDATE_ROLLBACK_COMPLETE", (
            f"rollback-stack ended in {answer['after_rollback']!r}")
        assert answer["after_redeploy"] == "UPDATE_COMPLETE", (
            f"the corrected redeploy ended in {answer['after_redeploy']!r}")
        for short in ("ses", "gdo"):
            fn = f"{prefix}-{short}"
            ver = lam.get_alias(FunctionName=fn, Name="LATEST")["FunctionVersion"]
            assert ver == "2", f"{short}'s alias is on {ver!r} after the redeploy, not the new '2'"
            vs = [v["Version"] for v in lam.list_versions_by_function(FunctionName=fn)["Versions"]]
            assert vs == ["$LATEST", "1", "2"], f"{short} versions after the redeploy: {vs!r}"
            env = lam.get_function_configuration(FunctionName=fn, Qualifier="2")["Environment"]["Variables"]
            assert env.get("version") == traj.REDEPLOY_MARKER, f"{short} v2 env {env!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket has DeletionPolicy Delete and no auto-empty custom resource,
        # so destroy's DELETE_FAILEDs unless this phase empties it first.
        bucket = outs["DeploymentBucketName"]
        assert _list_keys(ctx, bucket) == ["templates/corrected.json"], (
            f"the deployment bucket holds {_list_keys(ctx, bucket)!r} before cleanup")
        assert _empty(ctx, bucket) == 0, "cleanup left objects in the deployment bucket"
        assert _list_keys(ctx, bucket) == [], "the bucket still lists keys after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _client_error(lambda: cfn.describe_stack_resources(StackName=stack))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {stack!r} "
            f"(got {code!r}) — the delete did not release them")
        assert message == f"Stack with id {stack} does not exist", (
            f"describe_stack_resources on the deleted stack {stack!r} returned message {message!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=4.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _client_error(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _status(ctx, stack: str) -> str:
    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _terminal(ctx, stack: str) -> str:
    return _poll(lambda: _status(ctx, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=_STACK_DEADLINE_S, description=f"stack {stack} reached a terminal status")


def _deploy_estate(ctx, stack: str, prefix: str) -> dict:
    """Apply the alias-stack template; register the delete BEFORE the create; return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    state: dict = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the registered cleanup still performs a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        if _status(ctx, stack) == "GONE":
            state["deleted"] = 0
            return 0
        if _status(ctx, stack).endswith("_IN_PROGRESS"):
            _terminal(ctx, stack)
        cfn.delete_stack(StackName=stack)
        final = _poll(lambda: _status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=_STACK_DEADLINE_S, description=f"stack {stack} deleted")
        state["deleted"] = 0 if final == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            _empty(ctx, f"{prefix}-deploy")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "Prefix", "ParameterValue": prefix}],
                     Capabilities=["CAPABILITY_IAM"],
                     Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    status = _terminal(ctx, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"outputs": outs, "destroy": _delete}


def _setup(ctx, stack: str) -> str:
    """Force every Lambda alias to a hardcoded missing version and update; a no-op if already broken."""
    cfn = ctx.client("cloudformation")
    desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    if desc["StackStatus"] == "UPDATE_FAILED":
        return desc["StackStatus"]  # idempotency guard: already broken, skip
    assert desc["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"), (
        f"setup found the stack in {desc['StackStatus']!r}")
    body = cfn.get_template(StackName=stack, TemplateStage="Original")["TemplateBody"]
    tmpl = body if isinstance(body, dict) else json.loads(body)
    changed = 0
    for res in tmpl["Resources"].values():
        if res.get("Type") != "AWS::Lambda::Alias":
            continue
        ref = res["Properties"].get("FunctionName", {}).get("Ref", "")
        res["Properties"]["FunctionVersion"] = "593" if "SimpleEmailService" in ref else "268"
        changed += 1
    assert changed == 2, f"setup found {changed} AWS::Lambda::Alias resources in the template"
    cfn.update_stack(StackName=stack, TemplateBody=json.dumps(tmpl),
                     Parameters=[{"ParameterKey": p["ParameterKey"], "UsePreviousValue": True}
                                 for p in desc.get("Parameters", [])],
                     Capabilities=["CAPABILITY_IAM"], DisableRollback=True)
    return _terminal(ctx, stack)


def _stack_updates(ctx, stack: str) -> int:
    n = 0
    for page in ctx.client("cloudformation").get_paginator("describe_stack_events").paginate(
            StackName=stack):
        n += sum(1 for e in page["StackEvents"]
                 if e["LogicalResourceId"] == stack and e["ResourceStatus"] == "UPDATE_IN_PROGRESS")
    return n


def _solve(ctx, stack: str, outs: dict, traj) -> tuple[dict, tuple]:
    """Replay the fixed diagnose-and-fix sequence; return (what it derived, the ops it fired).

    The DERIVATION stays live: the versions are parsed from the events and read from the template
    at run time, so an emulator that recorded different reasons or kept a different template fails.
    """
    cfn, s3 = ctx.client("cloudformation"), ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudformation", "DescribeStacks")
    desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    live = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
    lids = {k: live[k.replace("Alias", "AliasLogicalId")] for k in _ALIASES}

    op("cloudformation", "DescribeStackEvents")
    events = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        events.extend(page["StackEvents"])
    from_events = {}
    for key, lid in lids.items():
        failed = [e for e in events if e["LogicalResourceId"] == lid
                  and e["ResourceStatus"] == "UPDATE_FAILED"]
        assert len(failed) == 1, f"{lid} has {len(failed)} UPDATE_FAILED events"
        reason = failed[0].get("ResourceStatusReason") or ""
        fn_arn = outs[key.replace("Alias", "Arn")]
        assert fn_arn in reason, f"{lid}'s failure reason does not name {fn_arn!r}: {reason!r}"
        m = re.search(traj.VERSION_RE, reason)
        from_events[key] = m.group(1) if m else None

    op("cloudformation", "GetTemplate")
    body = cfn.get_template(StackName=stack, TemplateStage="Original")["TemplateBody"]
    failed_tmpl = body if isinstance(body, dict) else json.loads(body)
    from_template = {k: failed_tmpl["Resources"][lid]["Properties"]["FunctionVersion"]
                     for k, lid in lids.items()}

    op("cloudformation", "RollbackStack")
    cfn.rollback_stack(StackName=stack)
    after_rollback = _terminal(ctx, stack)

    # The corrected template replaces each alias's literal FunctionVersion with GetAtt of a new
    # Version resource published by this redeploy, and bumps each function's `version` env
    # marker to the deployment that published it.
    fixed = copy.deepcopy(failed_tmpl)
    for lid in lids.values():
        alias = fixed["Resources"][lid]["Properties"]
        fn_logical = alias["FunctionName"]["Ref"]
        ver_logical = f"{fn_logical}RedeployVersion"
        fixed["Resources"][ver_logical] = {"Type": "AWS::Lambda::Version",
                                           "Properties": {"FunctionName": {"Ref": fn_logical}}}
        alias["FunctionVersion"] = {"Fn::GetAtt": [ver_logical, "Version"]}
        fixed["Resources"][fn_logical]["Properties"]["Environment"]["Variables"]["version"] = (
            traj.REDEPLOY_MARKER)
    bucket = live["DeploymentBucketName"]
    op("s3", "PutObject")
    s3.put_object(Bucket=bucket, Key="templates/corrected.json", Body=json.dumps(fixed).encode())
    op("s3", "GetObject")
    staged = s3.get_object(Bucket=bucket, Key="templates/corrected.json")["Body"].read().decode()
    op("cloudformation", "UpdateStack")
    cfn.update_stack(StackName=stack, TemplateBody=staged,
                     Parameters=[{"ParameterKey": "Prefix", "UsePreviousValue": True}],
                     Capabilities=["CAPABILITY_IAM"])
    after_redeploy = _terminal(ctx, stack)
    return ({"status": desc["StackStatus"], "from_events": from_events,
             "from_template": from_template, "after_rollback": after_rollback,
             "after_redeploy": after_redeploy}, tuple(fired))


def _list_keys(ctx, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains. NoSuchBucket is 0 —
    this also runs after destroy, when there is no bucket left to empty."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    return len(_list_keys(ctx, bucket))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
