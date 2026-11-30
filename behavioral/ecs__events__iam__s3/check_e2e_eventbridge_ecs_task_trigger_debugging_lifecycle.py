"""e2e-eventbridge-ecs-task-trigger-debugging-lifecycle."""

from __future__ import annotations

import contextlib
import json
import re
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-eventbridge-ecs-task-trigger-debugging-lifecycle"

#: The leading `deploy` token marks a check that ships a deployments/ template.
GROUP = "deploy-e2e-lifecycle"

#: CloudFormation, EC2 and Logs are deploy plumbing that the diagnosis never reads.
SERVICES = ["ecs", "events", "iam", "s3"]

#: No setup, pre-invoke or post-invoke phase: nothing is seeded and the diagnosis is read-only.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "eventbridge-ecs-task" / "template.json"

#: Above 300 s deliberately: a CloudFormation create plus delete of two roles, a cluster and a
#: rule cannot be promised inside the light band, and this lifts the suite's budget.
_STACK_DEADLINE_S = 600

# ===== the solve call sequence =====
# Only the calls are fixed; every value the call sequence derives is computed from what it reads.

#: The distinct (service, operation) pairs the call sequence issues, in first-issue order.
_TRAJECTORY_OPS: tuple[tuple[str, str], ...] = (
    ("events", "ListTargetsByRule"),
    ("ecs", "DescribeTaskDefinition"),
    ("iam", "ListRolePolicies"),
    ("iam", "GetRolePolicy"),
    ("s3", "ListBuckets"),
    ("events", "ListRules"),
    ("ecs", "ListClusters"),
    ("ecs", "ListTaskDefinitions"),
)

#: The equivalent AWS CLI commands, for reference only; never executed.
_TRAJECTORY_UPSTREAM_ARGV: tuple[tuple[str, ...], ...] = (
    ("aws", "events", "list-targets-by-rule", "--rule", "<rule>", "--query",
     "Targets[0].EcsParameters.TaskDefinitionArn", "--output", "text"),
    ("aws", "ecs", "describe-task-definition", "--task-definition", "<arn>", "--query",
     "taskDefinition.containerDefinitions[0].environment[?name=='S3_LOCATION'].value | [0]"),
    ("aws", "ecs", "describe-task-definition", "--task-definition", "<arn>", "--query",
     "taskDefinition.taskRoleArn"),
    ("aws", "iam", "list-role-policies", "--role-name", "<role>", "--query", "PolicyNames[0]"),
    ("aws", "iam", "get-role-policy", "--role-name", "<role>", "--policy-name", "<policy>",
     "--query", "PolicyDocument.Statement[].Resource"),
    ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name"),
    ("aws", "events", "list-rules", "--region", "<other>", "--query", "length(Rules)"),
    ("aws", "ecs", "list-clusters", "--region", "<other>", "--query", "length(clusterArns)"),
    ("aws", "ecs", "list-task-definitions", "--region", "<other>", "--query",
     "length(taskDefinitionArns)"),
)

#: Deliberate departures from the CLI commands: the second region is default-enabled (an opt-in
#: region may be disabled), and second-region listings are filtered to this stack's own names.
_TRAJECTORY_DEPARTURES = (
    "second region is default-enabled, not the opt-in ap-southeast-7",
    "second-region listings are filtered by this estate's own names",
)


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys a stack whose rule pins a task-definition revision and whose S3_LOCATION names an
    ungranted, absent bucket; read-only calls derive both faults, a second region holds nothing,
    and the stack is then destroyed and no longer described.
    """
    tok = ctx.unique_name("sim2real-ebecs-e2e-")
    s3_location = f"s3://{tok}-absent/pipelines/build-0001/artifact"
    # Any second default-enabled region will do; two literals so the pair never collapses to one.
    other_region = "us-west-2" if ctx.region != "us-west-2" else "us-east-2"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok, s3_location)
        out = est["outputs"]
        missing = sorted({"DeploymentBucketName", "TaskLogGroupName", "EcsClusterName", "TaskDefinitionArn",
                          "EventBridgeRuleName"} - set(out))
        assert missing == [], f"stack outputs missing {missing!r}: {out!r}"
        rule = ctx.client("events").describe_rule(Name=out["EventBridgeRuleName"])
        assert (rule["ScheduleExpression"], rule["State"]) == ("cron(05 23 27 * ? *)", "ENABLED"), (
            f"the deployed rule must be the enabled monthly cron, got "
            f"{(rule.get('ScheduleExpression'), rule.get('State'))!r}"
        )
        # Fault 1 survived provisioning: the parameter landed in the container verbatim.
        td = ctx.client("ecs").describe_task_definition(taskDefinition=out["TaskDefinitionArn"])["taskDefinition"]
        env = {e["name"]: e["value"] for e in td["containerDefinitions"][0]["environment"]}
        assert env.get("S3_LOCATION") == s3_location, (
            f"S3_LOCATION must be the literal deployed, got {env.get('S3_LOCATION')!r}"
        )
        # Fault 2 survived provisioning: Ref on AWS::ECS::TaskDefinition is the ARN WITH revision.
        assert re.fullmatch(r"arn:aws[\w-]*:ecs:[\w-]+:\d+:task-definition/[\w-]+:1", out["TaskDefinitionArn"]), (
            f"Ref on the task definition must resolve to a revision-qualified ARN, got {out['TaskDefinitionArn']!r}"
        )

    with j.phase("solve"):
        facts, _ = _solve(ctx, out["EventBridgeRuleName"], other_region)
        # Root cause 2: the target is pinned to the revision CloudFormation deployed.
        assert facts["td_arn"] == out["TaskDefinitionArn"], (
            f"the rule's target names {facts['td_arn']!r}, the stack deployed {out['TaskDefinitionArn']!r}"
        )
        assert facts["td_arn"].rsplit(":", 1)[1] == str(facts["revision"]) == "1", (
            f"the target must pin revision 1 explicitly, got {facts['td_arn']!r} (revision {facts['revision']!r})"
        )
        # Root cause 1: S3_LOCATION's bucket is not the one the task role may read, and does not exist.
        assert facts["s3_location"] == s3_location, f"derived S3_LOCATION {facts['s3_location']!r}"
        assert facts["granted_buckets"] == [out["DeploymentBucketName"]], (
            f"the task role's read grant must name exactly the deployment bucket "
            f"{out['DeploymentBucketName']!r}, derived {facts['granted_buckets']!r}"
        )
        assert facts["location_bucket"] not in facts["granted_buckets"], (
            f"S3_LOCATION's bucket {facts['location_bucket']!r} must not be granted"
        )
        assert out["DeploymentBucketName"] in facts["account_buckets"], (
            "ListBuckets must include the deployment bucket"
        )
        assert facts["location_bucket"] not in facts["account_buckets"], (
            f"the S3_LOCATION bucket {facts['location_bucket']!r} must not exist in the account"
        )
        # The second region holds nothing of this stack.
        far = {k: facts[k] for k in ("far_rules", "far_clusters", "far_task_definitions")}
        assert far == {"far_rules": [], "far_clusters": [], "far_task_definitions": []}, (
            f"{other_region} must hold none of the stack's rules, clusters or task definitions, got {far!r}"
        )

    with j.phase("cleanup"):
        # A non-empty bucket would make the stack's DeletionPolicy Delete end in DELETE_FAILED.
        assert _empty(ctx, out["DeploymentBucketName"]) == 0, "cleanup left objects in the deployment bucket"
        running = ctx.client("ecs").list_tasks(cluster=out["EcsClusterName"], desiredStatus="RUNNING")["taskArns"]
        assert running == [], f"no task may be running in the estate's cluster, found {running!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}, want {want!r})"
        )
        status = ctx.client("ecs").describe_task_definition(
            taskDefinition=out["TaskDefinitionArn"])["taskDefinition"]["status"]
        assert status == "INACTIVE", (
            f"deleting the stack must deregister the task definition revision, it reads {status!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== lifecycle plumbing =====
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
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})",
                  flush=True)


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check."""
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


def _deploy_estate(ctx, tok: str, s3_location: str) -> dict:
    """Create the stack, registering its delete BEFORE the create; return its outputs."""
    ctx.verify_account_safety()
    cfn, ec2 = ctx.client("cloudformation"), ctx.client("ec2")
    # VpcId/SubnetIds only configure the rule's network target (no task launches), so a private
    # VPC and subnet suffice. Registered before the stack, so LIFO deletes them after it.
    net_tags = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "Name", "Value": tok}]
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": net_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_vpc(VpcId=vpc)))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": net_tags}])[
        "Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_subnet(SubnetId=subnet)))
    subnets = [subnet]
    stack = tok
    state: dict = {"deleted": None, "td_arn": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        _leaks: list = []
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                _leaks.append(
                    (f"stack {stack} delete raised {type(exc).__name__}: {exc}", exc)
                )
            if _leaks:
                raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
                    (e for _, e in _leaks if e is not None), None
                )
            return
        if rc != 0:
            _leaks.append((f"stack {stack} did not reach DELETE_COMPLETE", None))
        # CloudFormation DEREGISTERS the revision; deleting the INACTIVE revision is ours to do.
        if state["td_arn"]:
            _quiet(f"task definition {state['td_arn']}",
                   lambda: ctx.client("ecs").delete_task_definitions(taskDefinitions=[state["td_arn"]]))
        if _leaks:
            raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
                (e for _, e in _leaks if e is not None), None
            )

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "VpcId", "ParameterValue": vpc},
                    {"ParameterKey": "SubnetIds", "ParameterValue": ",".join(subnets)},
                    {"ParameterKey": "S3Location", "ParameterValue": s3_location}],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    status = _poll_until(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the failure"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    state["td_arn"] = outs.get("TaskDefinitionArn")
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (NoSuchBucket is 0)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            left += len(page.get("Contents") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        print(f"could not empty {bucket}: {exc}", file=sys.stderr)
    return -1


def _solve(ctx, rule: str, other_region: str) -> tuple[dict, tuple]:
    """Run the read-only diagnosis; return (the facts it derived, the ops it fired)."""
    ev, ecs, iam, s3 = (ctx.client(s) for s in ("events", "ecs", "iam", "s3"))
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("events", "ListTargetsByRule")
    targets = ev.list_targets_by_rule(Rule=rule)["Targets"]
    assert len(targets) == 1, f"the estate's rule has one target, ListTargetsByRule returned {targets!r}"
    td_arn = targets[0]["EcsParameters"]["TaskDefinitionArn"]

    op("ecs", "DescribeTaskDefinition")
    td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    env = {e["name"]: e["value"] for e in td["containerDefinitions"][0]["environment"]}
    location = env.get("S3_LOCATION", "")
    m = re.fullmatch(r"s3://([^/]+)/.*", location)
    assert m, f"S3_LOCATION must be an s3:// URI, got {location!r}"
    role_name = td["taskRoleArn"].rsplit("/", 1)[-1]

    op("iam", "ListRolePolicies")
    policies = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert policies, f"the task role {role_name!r} has no inline policy"
    op("iam", "GetRolePolicy")
    doc = iam.get_role_policy(RoleName=role_name, PolicyName=policies[0])["PolicyDocument"]
    resources = [r for s in doc["Statement"]
                 for r in (s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]])]
    granted = sorted({b for r in resources for b in re.findall(r"s3:::([a-z0-9.-]+)", r)})

    op("s3", "ListBuckets")
    buckets: list[str] = []
    for page in s3.get_paginator("list_buckets").paginate():
        buckets += [b["Name"] for b in page.get("Buckets", [])]

    family = td["family"]
    cluster_name = targets[0]["Arn"].rsplit("/", 1)[-1]
    op("events", "ListRules")
    far_rules = [r["Name"] for r in ctx.client("events", region=other_region).list_rules(NamePrefix=rule)["Rules"]]
    op("ecs", "ListClusters")
    far_clusters = []
    for page in ctx.client("ecs", region=other_region).get_paginator("list_clusters").paginate():
        far_clusters += [a for a in page.get("clusterArns", []) if a.rsplit("/", 1)[-1] == cluster_name]
    op("ecs", "ListTaskDefinitions")
    far_tds = ctx.client("ecs", region=other_region).list_task_definitions(familyPrefix=family)["taskDefinitionArns"]

    facts = {"td_arn": td_arn, "revision": td["revision"], "s3_location": location,
             "location_bucket": m.group(1), "granted_buckets": granted, "account_buckets": buckets,
             "far_rules": far_rules, "far_clusters": far_clusters, "far_task_definitions": far_tds}
    return facts, tuple(fired)


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition; never a fixed sleep standing in for a wait."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _drop_net(fn, attempts: int = 24, delay_s: float = 5.0) -> None:
    """Delete one network resource this check minted, retrying while the stack's security group
    drains; RAISES on any other failure or when the dependency never clears."""
    for i in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or i == attempts - 1:
                raise
            time.sleep(delay_s)


def _quiet(what: str, fn) -> None:
    """A teardown step: raises unless the resource is already gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code not in ("NoSuchEntity", "NoSuchBucket"):
            raise RuntimeError(f"{what}: {code}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
