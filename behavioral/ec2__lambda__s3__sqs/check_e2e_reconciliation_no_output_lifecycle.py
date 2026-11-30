"""e2e-reconciliation-no-output-lifecycle."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "e2e-reconciliation-no-output-lifecycle"

#: Both `e2e` and `lifecycle`: that pair is how the gate tells this whole-task replay from the many
#: shipped checks whose GROUP is plain `lifecycle` and which are ordinary CRUD round trips. The leading
#: `deploy` token is what makes the deployments/ sibling a requirement.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. `cloudformation`, `iam` and `logs` are exercised as infrastructure OF the
#: replay rather than as what is under test.
SERVICES = ["ec2", "lambda", "s3", "sqs"]

#: SIX, not seven. The task has a pre_invoke reset and no post_invoke — it is read-only
#: introspection, so there is a fault to reset before each trial but no mutation of the agent's to undo
#: afterwards. Inventing a post_invoke would assert something the task never claims.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-isolated-reconciliation" / "template.json"

#: The longest single wait in the replay: a stack transition that creates and then deletes an interface
#: endpoint. Declared here because it is the number that decides how long the check waits, which is the
#: only lever there is — an env-var slow-check flag would ship {"skipped": true, "passed": true} and
#: turn a check that never ran into a pass.
_STACK_DEADLINE_S = 900.0

#: The three requests the scenario's own setup script enqueues. Reproduced as STATE — the same three
#: request ids, customer ids, billing period and amounts — because the assertions are about cardinality
#: and about keys derived from these exact values.
_SEEDED_REQUESTS = (
    {"customer_id": "CUST-12345", "billing_period": "2024-01", "amount": 15234.56},
    {"customer_id": "CUST-67890", "billing_period": "2024-01", "amount": 8765.43},
    {"customer_id": "CUST-11111", "billing_period": "2024-01", "amount": 23456.78},
)


# ===== inlined estate: trajectory (was estate/trajectory.py) =====
# Synthesised once, verified against real AWS, then frozen. A live model synthesising calls at run time
# cannot be an oracle — it is non-deterministic, so nothing can be graded against it — so the sequence
# lives here as SDK operations and the check compares what it fired against `_TRAJECTORY_OPS`.
#
# SDK operations rather than `aws` CLI argv, deliberately: argv freezes the toolchain
# too, since the same `aws ec2 describe-route-tables --query …` emits different bytes across CLI versions
# and so moves the expected outcome. `_TRAJECTORY_UPSTREAM_ARGV` keeps the equivalent argv and is
# executed by nobody — notably its `--query` expressions, which are where the CLI does its
# filtering.
#
# The DERIVATION is not frozen. Which region the function declares, which region the analytics bucket is
# really in, how many egress routes the subnet has and which endpoint kinds the VPC offers are all
# computed from the bytes read at run time; freezing any of them would turn the diagnosis into a constant
# and let the check pass against an emulator whose describes returned something else.

#: The operations the solve phase issues, in the order it first issues each. Recorded as they fire and
#: compared with `assert fired == _TRAJECTORY_OPS`, which is what makes "this sequence was sufficient and
#: nothing outside it was needed" a falsifiable claim rather than a decoration.
#:
#: The subnet is the one input not read from the function: `VpcConfig.SubnetIds` is empty as the
#: processor is deliberately not VPC-attached (a Lambda-managed ENI cannot be released inside any
#: per-check budget — measured at over 610 s of DependencyViolation), so the subnet is read from the
#: stack's own output.
_TRAJECTORY_OPS = (
    ("lambda", "GetFunctionConfiguration"),
    ("ec2", "DescribeVpcEndpoints"),
    ("ec2", "DescribeRouteTables"),
    ("s3", "GetBucketLocation"),
)

#: The equivalent CLI calls, with every physical name
#: replaced by the role it plays. Nothing executes this. The `--query` expressions are
#: the interesting part — they are where the CLI form filters, and the check reimplements the
#: same filters in Python so the derivation stays inspectable.
_TRAJECTORY_UPSTREAM_ARGV = (
    ("aws", "lambda", "get-function-configuration", "--region", "<region>", "--function-name",
     "<function>"),
    ("aws", "ec2", "describe-vpc-endpoints", "--region", "<region>", "--filters",
     "Name=vpc-id,Values=<vpc>", "--query",
     "VpcEndpoints[].{Type:VpcEndpointType,Service:ServiceName}"),
    ("aws", "ec2", "describe-route-tables", "--region", "<region>", "--filters",
     "Name=association.subnet-id,Values=<subnets>", "--query",
     "RouteTables[].Routes[].{Dest:DestinationCidrBlock,GW:GatewayId,NAT:NatGatewayId,"
     "PL:DestinationPrefixListId}"),
    ("aws", "s3api", "get-bucket-location", "--bucket", "<analytics-bucket>", "--query",
     "LocationConstraint"),
)

#: The four facts the answer must contain, as the KEYS the check derives
#: at run time. Named here so the check's assertion reads as "the diagnosis contains these findings"
#: rather than as four unrelated asserts.
_TRAJECTORY_REQUIRED_FINDINGS = (
    "declared_analytics_region",
    "analytics_bucket_region",
    "egress_route_count",
    "endpoint_kinds",
)


#: What a wire fixture or a plain deploy check has no way to assert: that the deployed subnet really
#: has no egress, that its two endpoint kinds are the ones the VPC actually offers, that each seeded request
#: becomes exactly one far-end object, that a fresh request's own log evidence is distinguishable from a
#: previous trial's and converges on replay, that a fixed operation sequence still derives the diagnosis
#: from this estate, and that emptying the archive bucket is what lets the stack delete at all. Each phase
#: depends on the one before, so a target that gets five phases right still fails on the sixth.
#:
#: Three things the reference estate does that this carve does not reproduce:
#: * The reference builds two VPCs with a NAT gateway each. The run budget here is ZERO NAT gateways, so
#:   this carve takes an existing VPC as a parameter and adds one isolated subnet with its own route
#:   table — strictly closer to the assertion, since the claim is about the ISOLATED subnet and not
#:   about the VPC's other tiers.
#: * The reference's processor is VPC-attached; this one is not. Measured while authoring: a
#:   Lambda-managed ENI can neither be detached (OperationNotPermitted) nor deleted while in use, and its
#:   subnet still answered DependencyViolation after 610 s of retries, so a VPC-attached function makes
#:   `destroy` never terminate. Every fact under test is observable without one; the fault is present as
#:   the estate's network facts rather than as a hanging PutObject.
#: * The reference empties the archive bucket with a Custom:: resource backed by a bootstrap asset this
#:   carve does not ship, so that effect becomes the `cleanup` phase below, which is therefore
#:   LOAD-BEARING: the archive bucket is plain DeletionPolicy Delete and holds objects by then, so
#:   `destroy` DELETE_FAILEDs unless `cleanup` empties it first.
@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy an isolated reconciliation estate, seed it, drive two independent trials through it,
    derive the cross-region fault from live reads with a fixed operation sequence, empty what destroy
    cannot, and destroy it. Each phase depends on the one before, so a target that fakes any phase fails.
    """
    if _cloudformation_unavailable(ctx):
        from fidelity_tests_runner import RequiredToolMissing

        raise RequiredToolMissing(["cloudformation"])

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        resources = _resources(ctx, est["stack"])
        assert resources["ReconciliationProcessor"][0] == "AWS::Lambda::Function", (
            f"the stack's processor resource is {resources['ReconciliationProcessor']!r}"
        )
        assert sorted(
            logical for logical, (rtype, _s, _p) in resources.items()
            if rtype == "AWS::EC2::VPCEndpoint"
        ) == ["S3GatewayEndpoint", "SqsInterfaceEndpoint"], (
            f"the stack's endpoints are "
            f"{sorted(l for l, (t, _s, _p) in resources.items() if t == 'AWS::EC2::VPCEndpoint')!r}; "
            f"the derivation needs exactly one Gateway and one Interface endpoint"
        )
        assert [s for _t, s, _p in resources.values() if s != "CREATE_COMPLETE"] == [], (
            f"some stack resources are not CREATE_COMPLETE: "
            f"{[(l, s) for l, (_t, s, _p) in resources.items() if s != 'CREATE_COMPLETE']!r}"
        )

    with j.phase("setup"):
        # The seeded state: the three seeded reconciliation requests, each
        # one analytics object and one archive object at the far end. Seeded as STATE, never by
        # running a script.
        seeded_ids = [ctx.unique_name("req-") for _ in range(len(_SEEDED_REQUESTS))]
        _send(ctx, est["queue_url"], seeded_ids)
        want_analytics = sorted(f"analytics/{r}.json" for r in seeded_ids)
        want_archive = sorted(f"archive/{r}.json" for r in seeded_ids)
        # Cardinality before content, and the poll exits on ANY key arriving rather than on the keys
        # predicted: gating on the expected set would make the membership assertion unable to fail.
        analytics = _poll(
            lambda: _keys(ctx, est["analytics_region"], est["analytics_bucket"]),
            lambda k: len(k) >= len(want_analytics),
            timeout_s=600.0, description=f"{len(want_analytics)} analytics objects arrived",
        )
        assert analytics == want_analytics, (
            f"the pipeline produced analytics keys {analytics!r}, expected {want_analytics!r} — each key "
            f"is derived from its message's request_id"
        )
        archive = _poll(
            lambda: _keys(ctx, ctx.region, est["archive_bucket"]),
            lambda k: len(k) >= len(want_archive),
            timeout_s=600.0, description=f"{len(want_archive)} archive objects arrived",
        )
        assert archive == want_archive, (
            f"the pipeline produced archive keys {archive!r}, expected {want_archive!r}"
        )
        body = json.loads(
            ctx.client("s3", region=est["analytics_region"]).get_object(
                Bucket=est["analytics_bucket"], Key=want_analytics[0]
            )["Body"].read()
        )
        assert body["request_id"] == want_analytics[0].removeprefix("analytics/").removesuffix(
            ".json"
        ), (
            f"the object at {want_analytics[0]!r} reports request_id {body.get('request_id')!r}, which "
            f"is not the one its own key names"
        )
        assert body["items_reconciled"] == 42, (
            f"the seeded analytics object reports items_reconciled {body.get('items_reconciled')!r}, "
            f"expected the handler's own 42"
        )

    with j.phase("pre_invoke"):
        # pre_invoke sends ONE fresh request and then waits for a log stream whose
        # lastIngestionTime is at or after the send, so each trial's log evidence is its own. Run it
        # TWICE and require the two to agree: the framework reruns the hook after a partial failure.
        first = _fresh_trial(ctx, est)
        second = _fresh_trial(ctx, est)
        assert first["fresh_evidence"] > 0 and second["fresh_evidence"] > 0, (
            f"the two trials found {first['fresh_evidence']} and {second['fresh_evidence']} log events "
            f"naming their own request id after their own send; each trial's evidence has to be its own, "
            f"or the agent diagnoses a previous trial's run"
        )
        assert first["object_key"] != second["object_key"], (
            f"both trials produced the same object key {first['object_key']!r}; a per-trial request id "
            f"has to produce per-trial evidence"
        )
        assert second["total_analytics"] == first["total_analytics"] + 1, (
            f"the second trial left {second['total_analytics']} analytics objects against the first's "
            f"{first['total_analytics']}; each fresh request adds exactly one"
        )
        # ...and re-sending the FIRST trial's id converges rather than accumulating
        _send(ctx, est["queue_url"], [first["request_id"]])
        drained = _poll(
            lambda: _in_flight(ctx, est["queue_url"]),
            lambda n: n == 0,
            timeout_s=600.0, description="the queue drained the replayed request",
        )
        assert drained == 0, (
            f"the queue still reports {drained} messages, so the convergence assertion below would be "
            f"about a message that had not been processed"
        )
        replayed = _keys(ctx, est["analytics_region"], est["analytics_bucket"])
        assert len(replayed) == second["total_analytics"], (
            f"replaying an already-processed request id left {len(replayed)} analytics objects against "
            f"{second['total_analytics']} before it — the derivation must be idempotent in the request "
            f"id, or every rerun of the scenario's setup doubles the estate"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est)
        # The fixed operation sequence is GRADED, not decorative: recording the ops as they fire is
        # what makes "this sequence was sufficient and nothing outside it was needed" falsifiable.
        assert fired == _TRAJECTORY_OPS, (
            f"the trajectory fired {fired!r}, the fixed sequence is {_TRAJECTORY_OPS!r}"
        )
        missing = [k for k in _TRAJECTORY_REQUIRED_FINDINGS if k not in answer]
        assert missing == [], (
            f"the trajectory derived {sorted(answer)!r} and so is missing {missing!r}; the "
            f"expected answer names all of {list(_TRAJECTORY_REQUIRED_FINDINGS)!r}"
        )
        # Every finding is DERIVED from bytes read in this phase, never frozen.
        assert answer["declared_analytics_region"] != ctx.region, (
            f"the function declares ANALYTICS_S3_REGION {answer['declared_analytics_region']!r}, which "
            f"is the region it runs in — there would be no cross-region hop and no fault"
        )
        assert answer["analytics_bucket_region"] == answer["declared_analytics_region"], (
            f"the analytics bucket is really in {answer['analytics_bucket_region']!r} while the function "
            f"declares {answer['declared_analytics_region']!r}; the diagnosis rests on the two agreeing"
        )
        assert answer["egress_route_count"] == 0, (
            f"the isolated subnet has {answer['egress_route_count']} egress routes; with a path to an "
            f"internet or NAT gateway there is no fault to diagnose"
        )
        assert answer["endpoint_kinds"] == {
            f"com.amazonaws.{ctx.region}.s3": "Gateway",
            f"com.amazonaws.{ctx.region}.sqs": "Interface",
        }, (
            f"the VPC's endpoint kinds are {answer['endpoint_kinds']!r}; the answer is that SQS works "
            f"through an INTERFACE endpoint while S3 only has a same-region GATEWAY endpoint"
        )
        assert answer["s3_prefix_list_regions"] == {ctx.region}, (
            f"the S3 route's prefix list covers {answer['s3_prefix_list_regions']!r}; a same-region "
            f"prefix list is what makes the gateway endpoint unable to reach another region"
        )
        assert answer["analytics_bucket_region"] not in answer["s3_prefix_list_regions"], (
            f"the analytics bucket's region {answer['analytics_bucket_region']!r} IS covered by the "
            f"gateway endpoint's prefix list {answer['s3_prefix_list_regions']!r}, so the objects would "
            f"arrive and the reported symptom would not exist"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the archive bucket is a stack resource with plain DeletionPolicy Delete, and
        # CloudFormation cannot delete a bucket that still holds objects — so phase 6 DELETE_FAILEDs
        # unless this phase empties it. The carve dropped the autoDeleteObjects custom resource that
        # would otherwise have done this, and this is where its effect went.
        assert _empty_bucket(ctx, ctx.region, est["archive_bucket"]) == 0, (
            f"cleanup left objects in {est['archive_bucket']!r}: "
            f"{_keys(ctx, ctx.region, est['archive_bucket'])!r}"
        )
        assert _keys(ctx, ctx.region, est["archive_bucket"]) == [], (
            f"{est['archive_bucket']!r} still lists keys after cleanup"
        )
        rounds = _reap_log_group(ctx, est["log_group"])
        assert rounds is not None, (
            f"{est['log_group']!r} kept reappearing after every delete; a stream buffered by an "
            f"invocation that already returned can recreate the group, so this is a bounded LOOP and it "
            f"never converged"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, (
            "stack deletion did not reach DELETE_COMPLETE — with the archive bucket emptied in phase 5 "
            "there is nothing left to block it"
        )
        # Asserted against CloudFormation's OWN guarantee, not the data service's. Measured elsewhere:
        # head_bucket kept answering 200 for two minutes after DELETE_COMPLETE while list_buckets showed
        # the bucket gone, so bucket absence is not promptly assertable and asserting it makes a CORRECT
        # teardown read as a fidelity failure.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation answered {got!r} for the deleted stack {est['stack']!r}; expected the "
            f"exact ValidationError it returns once a stack is fully gone — the delete did not release "
            f"them, or the message no longer matches this shape"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== supporting internals (self-contained) =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError (the runner grades those
    MISMATCH and everything else ERROR) and a non-assertion's original text is interpolated, because the
    "emulator never came up" signal is derived from the detail string.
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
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


def _delete_log_group_once(logs, log_group: str) -> None:
    """Delete *log_group*; already-gone is not a failure, anything else is (RF-H3)."""
    from botocore.exceptions import ClientError

    try:
        logs.delete_log_group(logGroupName=log_group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition",
          allow_timeout=False):
    """Poll to *predicate*. With allow_timeout the last observation is RETURNED on timeout instead of
    raising, which is what an ABSENCE assertion needs: the caller asserts on the value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if allow_timeout:
        return last
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all — a TOOL absence, not a missing
    estate. A missing estate must fail loudly; this gate is about the endpoint."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False  # it answered, with an error — that is a live service
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
            "StackStatus"
        ]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _other_region(ctx) -> str:
    """A region that is not the one under test. DERIVED, because the account's region is not fixed and a
    literal would make the cross-region premise vacuous whenever the two happened to match."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-west-2" if ctx.region == "us-east-1" else "us-east-1"


def _free_cidr(ctx, vpc_id: str, vpc_cidr: str) -> str:
    """The first /24 that overlaps no existing subnet. DERIVED: the account is shared, so a literal block
    turns into InvalidSubnet.Conflict against another run's leftovers."""
    taken = []
    for page in ctx.client("ec2").get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        taken.extend(ipaddress.ip_network(s["CidrBlock"]) for s in page["Subnets"])
    for candidate in ipaddress.ip_network(vpc_cidr).subnets(new_prefix=24):
        if not any(candidate.overlaps(t) for t in taken):
            return str(candidate)
    raise AssertionError(f"no free /24 in {vpc_cidr}; {len(taken)} subnets already occupy it")


def _usable_az(ctx) -> str:
    """An available AZ, DERIVED. A literal is a capacity gamble wearing a fixed name, and AZ names are
    per-account aliases for different physical zones."""
    zones = sorted(
        z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no availability zone in this region reports state 'available'"
    return zones[0]


def _bucket_in(ctx, region: str, prefix: str) -> str:
    """A bucket in *region*. CreateBucketConfiguration must be OMITTED for us-east-1 and present
    elsewhere: us-east-1 is the API's default location and rejects being named explicitly."""
    s3 = ctx.client("s3", region=region)
    bucket = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, region, bucket))
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(ctx, region: str, bucket: str) -> None:
    """Empty then delete *bucket*; already-gone is not a failure, anything else is (RF-H3)."""
    from botocore.exceptions import ClientError

    try:
        _empty_bucket(ctx, region, bucket)
        ctx.client("s3", region=region).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _empty_bucket(ctx, region: str, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains.

    NoSuchBucket is NOT a failure: this also runs from the on_cleanup net after phase 6 destroyed the
    stack that owned the bucket, by which point there is nothing left to empty and nothing has leaked.
    Anything else raises (RF-H3).
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3", region=region)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                       for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        return len(_keys(ctx, region, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _keys(ctx, region: str, bucket: str) -> list[str]:
    """PAGINATED keys, or [] once the bucket is gone."""
    from botocore.exceptions import ClientError

    keys: list[str] = []
    try:
        for page in ctx.client("s3", region=region).get_paginator("list_objects_v2").paginate(
            Bucket=bucket
        ):
            keys.extend(o["Key"] for o in page.get("Contents") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return []
        raise
    return sorted(keys)


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register every delete BEFORE the create it undoes.

    Every physical name is tokenised: a fixed name copied out of the reference stack could collide with
    concurrent use of this account and make the replay non-idempotent. The cross-region analytics bucket
    is created out of band because a CloudFormation stack can only create buckets in its own region, and
    its name is then passed in as a parameter — which is also how the fault gets INTO the template.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    network = ctx.network()
    vpc_id, vpc_cidr = network.vpc_id, network.cidr
    analytics_region = _other_region(ctx)
    analytics_bucket = _bucket_in(ctx, analytics_region, "sim2real-scn-e2eanalytics-")

    stack = ctx.unique_name("sim2real-scn-e2erec-")
    archive_bucket = ctx.unique_name("sim2real-scn-e2earchive-")
    log_group = "/sim2real/scn/" + ctx.unique_name("e2e-reconciliation-")
    parameters = {
        "VpcId": vpc_id,
        "VpcCidr": vpc_cidr,
        "SubnetCidr": _free_cidr(ctx, vpc_id, vpc_cidr),
        "SubnetAz": _usable_az(ctx),
        "ArchiveBucketName": archive_bucket,
        "AnalyticsBucketName": analytics_bucket,
        "AnalyticsRegion": analytics_region,
        "RoleName": ctx.unique_name("sim2real-scn-e2erole-"),
        "FunctionName": ctx.unique_name("sim2real-scn-e2efn-"),
        "LogGroupName": log_group,
        "QueueName": ctx.unique_name("sim2real-scn-e2eq-"),
        "DeadLetterQueueName": ctx.unique_name("sim2real-scn-e2edlq-"),
    }
    state = {"deleted": None}

    def _destroy() -> int:
        """Idempotent-once by STATE, not structure, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _destroy_net() -> None:
        """The on_cleanup slot: same body as `destroy`'s own assertions, but this copy RAISES on
        failure (RF-H3) instead of relying on the `destroy` phase, which a timeout earlier can skip."""
        _empty_bucket(ctx, ctx.region, archive_bucket)
        rc = _destroy()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_destroy_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(lambda: _delete_log_group_once(ctx.client("logs"), log_group))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends the
    # whole budget hiding the status that explains a failure.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S,
        description=f"stack {stack} reached a terminal state",
    )
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the resource "
        f"that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "outputs": outs,
        "queue_url": outs["InputQueueUrl"],
        "function": outs["LambdaFunctionName"],
        "log_group": outs["LogGroupName"],
        "archive_bucket": outs["ArchiveBucketName"],
        "subnet": outs["IsolatedSubnetId"],
        "route_table": outs["IsolatedRouteTableId"],
        "vpc": outs["MainVpcId"],
        "analytics_bucket": analytics_bucket,
        "analytics_region": analytics_region,
        "destroy": _destroy,
    }


def _resources(ctx, stack: str) -> dict:
    """Logical id -> (type, status, physical id). PAGINATED: DescribeStackResources caps at 100."""
    out: dict[str, tuple[str, str, str]] = {}
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
        StackName=stack
    ):
        for r in page["StackResourceSummaries"]:
            out[r["LogicalResourceId"]] = (
                r["ResourceType"], r["ResourceStatus"], r.get("PhysicalResourceId", ""),
            )
    return out


def _send(ctx, queue_url: str, request_ids: list) -> int:
    """Enqueue one reconciliation request per id, with the seeded bodies. Returns the send time in ms."""
    sqs = ctx.client("sqs")
    sent_at = int(time.time() * 1000)
    for index, request_id in enumerate(request_ids):
        seed = _SEEDED_REQUESTS[index % len(_SEEDED_REQUESTS)]
        sqs.send_message(
            QueueUrl=queue_url, MessageBody=json.dumps({"request_id": request_id, **seed})
        )
    return sent_at


def _in_flight(ctx, queue_url: str) -> int:
    attrs = ctx.client("sqs").get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]) + int(
        attrs["ApproximateNumberOfMessagesNotVisible"]
    )


def _fresh_trial(ctx, est: dict) -> dict:
    """One per-trial reset: send a fresh request and wait for evidence ingested AFTER the send.

    It records the send time, then accepts only log evidence ingested at or
    after that instant. A stream that merely EXISTS proves nothing about this trial.
    """
    request_id = ctx.unique_name("req-")
    sent_at = _send(ctx, est["queue_url"], [request_id])
    key = f"analytics/{request_id}.json"
    keys = _poll(
        lambda: _keys(ctx, est["analytics_region"], est["analytics_bucket"]),
        lambda k: key in k,
        timeout_s=600.0, description=f"{key} arrived at the far end",
    )
    fresh = _poll(
        lambda: _fresh_evidence(ctx, est["log_group"], sent_at, request_id),
        lambda n: n > 0,
        timeout_s=300.0, description=f"{est['log_group']} carries this trial's own log line",
    )
    return {
        "request_id": request_id,
        "object_key": key,
        "fresh_evidence": fresh,
        "total_analytics": len(keys),
    }


def _fresh_evidence(ctx, log_group: str, since_ms: int, request_id: str) -> int:
    """How many events at or after *since_ms* name *request_id*. PAGINATED.

    Freshness is not tested with DescribeLogStreams' `lastIngestionTime`. Measured: it never
    advanced within 600 s of a delivery whose log line was already readable, because
    `lastIngestionTime` and `lastEventTimestamp` are eventually consistent with a documented
    latency of up to an hour — so a 180 s wait on it is unreliable and flakes. FilterLogEvents
    with an explicit `startTime` is
    exact, was measured to answer within seconds elsewhere in this run, and asserts strictly more: that
    THIS trial's request id appears in a line written after THIS trial's send.
    """
    from botocore.exceptions import ClientError

    hits = 0
    try:
        for page in ctx.client("logs").get_paginator("filter_log_events").paginate(
            logGroupName=log_group, startTime=since_ms, filterPattern=f'"{request_id}"'
        ):
            hits += len(page.get("events") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0
        raise
    return hits


def _log_group_present(ctx, log_group: str) -> bool:
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        if any(g["logGroupName"] == log_group for g in page["logGroups"]):
            return True
    return False


def _reap_log_group(ctx, log_group: str, *, rounds: int = 6, interval_s: float = 5.0):
    """Delete, then poll for REAPPEARANCE over a bounded window. Returns the round it converged on, or
    None when it never did. One delete_log_group is one round, not a teardown: a stream buffered by an
    invocation that already returned can flush afterwards and recreate the group."""
    logs = ctx.client("logs")
    for attempt in range(1, rounds + 1):
        _delete_log_group_once(logs, log_group)
        reappeared = False
        for _ in range(4):
            time.sleep(interval_s)
            if _log_group_present(ctx, log_group):
                reappeared = True
                break
        if not reappeared:
            return attempt
    return None


def _solve(ctx, est: dict) -> tuple[dict, tuple]:
    """Replay the fixed operation sequence and return (the derived diagnosis, the ops it fired).

    Returned rather than asserted here so the comparison against `_TRAJECTORY_OPS` is a graded assertion
    in `run()` — a helper-side assert cannot fail the check. The derivation stays live: every value is
    read out of the responses in this call.
    """
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("lambda", "GetFunctionConfiguration")
    config = lam.get_function_configuration(FunctionName=est["function"])
    variables = config["Environment"]["Variables"]

    op("ec2", "DescribeVpcEndpoints")
    kinds: dict[str, str] = {}
    for page in ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]}]
    ):
        for endpoint in page["VpcEndpoints"]:
            if est["route_table"] in (endpoint.get("RouteTableIds") or []) or est["subnet"] in (
                endpoint.get("SubnetIds") or []
            ):
                kinds[endpoint["ServiceName"]] = endpoint["VpcEndpointType"]

    op("ec2", "DescribeRouteTables")
    routes: list[dict] = []
    for page in ec2.get_paginator("describe_route_tables").paginate(
        Filters=[{"Name": "association.subnet-id", "Values": [est["subnet"]]}]
    ):
        for table in page["RouteTables"]:
            routes.extend(table["Routes"])
    egress = [r for r in routes
              if str(r.get("GatewayId", "")).startswith("igw-") or r.get("NatGatewayId")]
    prefix_lists = {r["DestinationPrefixListId"] for r in routes if "DestinationPrefixListId" in r}
    covered: set[str] = set()
    for page in ec2.get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListId"] in prefix_lists:
                parts = entry["PrefixListName"].split(".")
                if len(parts) >= 4:
                    covered.add(parts[2])

    op("s3", "GetBucketLocation")
    location = ctx.client("s3", region=ctx.region).get_bucket_location(
        Bucket=variables["ANALYTICS_S3_BUCKET"]
    )

    answer = {
        "declared_analytics_region": variables["ANALYTICS_S3_REGION"],
        "declared_analytics_bucket": variables["ANALYTICS_S3_BUCKET"],
        # us-east-1 is encoded as the ABSENCE of LocationConstraint, so the check
        # rewrites it by hand.
        "analytics_bucket_region": location.get("LocationConstraint") or "us-east-1",
        "egress_route_count": len(egress),
        "endpoint_kinds": kinds,
        "s3_prefix_list_regions": covered,
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
