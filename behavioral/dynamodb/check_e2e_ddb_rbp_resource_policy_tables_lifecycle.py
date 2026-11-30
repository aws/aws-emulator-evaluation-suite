"""e2e-ddb-rbp-resource-policy-tables-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-rbp-resource-policy-tables-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation and IAM are infrastructure of the scenario, not what is under test.
SERVICES = ["dynamodb"]

#: No pre/post-invoke phase: the task is read-only. The scenario's custom resource's onCreate and
#: onDelete become `setup` and `cleanup`.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-rbp" / "template.json"

#: The stack is deployed into ctx.region and the other of these two regions.
_TASK_REGIONS = ("us-east-1", "us-west-2")

#: Two stacks with an IAM user each do not reliably finish within 300 s.
_STACK_DEADLINE_S = 600

#: Resource-policy puts are asynchronous (GET lags, a further update is briefly ResourceInUse) and a
#: freshly created principal is briefly refused as invalid; each such wait polls within this bound.
_SETTLE_DEADLINE_S = 240

#: The four item actions the policy grants its user.
_UPSTREAM_ACTIONS = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                     "dynamodb:DeleteItem"]


# The solve sequence: list the tables, describe each for its ARN, probe each ARN for a policy, in
# both regions. Which tables qualify is derived at run time from GetResourcePolicy. Each op is
# recorded the first time it is issued, so pagination and table count do not move the sequence.
_TRAJ_OPS = (
    ("dynamodb", "ListTables"),
    ("dynamodb", "DescribeTable"),
    ("dynamodb", "GetResourcePolicy"),
)

#: The equivalent CLI sequence, for reference only; never executed.
_TRAJ_UPSTREAM_ARGV = (
    ("aws", "dynamodb", "list-tables", "--region", "$REGION", "--query", "TableNames[]",
     "--output", "text"),
    ("aws", "dynamodb", "describe-table", "--region", "$REGION", "--table-name", "$TABLE",
     "--query", "Table.TableArn", "--output", "text"),
    ("aws", "dynamodb", "get-resource-policy", "--region", "$REGION", "--resource-arn", "$ARN",
     "--query", "Policy", "--output", "text"),
)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In two regions: the new stack's tables have no policy, an attached policy is served verbatim,
    the solve finds one policy table and its user per region, detach shows, and destroy is clean.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    """
    regions = (ctx.region, next(r for r in _TASK_REGIONS if r != ctx.region))
    tok = ctx.unique_name("sim2real-rbp-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok, regions)
        for region in regions:
            out = est["outputs"][region]
            ddb = ctx.client("dynamodb", region=region)
            want = est["names"][region]
            assert (out.get("DynamoDBTableWithStream"), out.get("DynamoDBTableTableWithPolicy"),
                    out.get("DDBUser")) == (want["stream"], want["policy"], want["user"]), (
                f"[{region}] the stack's outputs {out!r} do not name the parameters {want!r}"
            )
            first = ddb.describe_table(TableName=want["stream"])["Table"]
            assert first["ProvisionedThroughput"]["ReadCapacityUnits"] == 5 and (
                first["ProvisionedThroughput"]["WriteCapacityUnits"] == 5), (
                f"[{region}] the provisioned table reports {first['ProvisionedThroughput']!r}"
            )
            second = ddb.describe_table(TableName=want["policy"])["Table"]
            assert second["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
                f"[{region}] the policy table reports {second.get('BillingModeSummary')!r}"
            )
            assert second["TableArn"] == out["TableWithPolicyArn"], (
                f"[{region}] DescribeTable says {second['TableArn']!r}, the stack output says "
                f"{out['TableWithPolicyArn']!r}"
            )
            user = ctx.client("iam").get_user(UserName=want["user"])["User"]
            assert user["Arn"] == out["DDBUserArn"], (
                f"[{region}] IAM reports {user['Arn']!r} for the stack's user, the stack says "
                f"{out['DDBUserArn']!r}"
            )
            for table in (first, second):
                got, msg = _policy_error(ddb, table["TableArn"])
                assert got == "PolicyNotFoundException", (
                    f"[{region}] {table['TableName']!r} already answers {got!r}; the template "
                    f"attaches no policy, the setup phase does"
                )
                expected = ("Resource-based policy not found for the provided ResourceArn: "
                            f"{table['TableArn']}")
                assert msg == expected, f"[{region}] expected message {expected!r}, got {msg!r}"

    with j.phase("setup"):
        # One PutResourcePolicy per region, naming that region's user; teardown registered first.
        ctx.on_cleanup(lambda: _detach_net(ctx, est, regions))
        revs = {}
        docs = {}
        for region in regions:
            out = est["outputs"][region]
            doc = {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": out["DDBUserArn"]},
                "Action": list(_UPSTREAM_ACTIONS),
                "Resource": out["TableWithPolicyArn"],
            }]}
            ddb = ctx.client("dynamodb", region=region)
            revs[region] = _put_policy_new_principal(ddb, out["TableWithPolicyArn"], doc)
            docs[region] = doc
            served = _get_policy_or_code(ddb, out["TableWithPolicyArn"])
            assert isinstance(served, dict) and served["RevisionId"] == revs[region], (
                f"[{region}] GET after setup answers {served!r}, expected revision "
                f"{revs[region]!r}"
            )
            assert _canon(json.loads(served["Policy"])) == _canon(doc), (
                f"[{region}] the attached policy is served as {served['Policy']!r}, expected the "
                f"document setup put {doc!r}"
            )

    with j.phase("solve"):
        answer, principals, misses, fired = _solve(ctx, tok, regions)
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        expected = {r: [est["names"][r]["policy"]] for r in regions}
        assert answer == expected, (
            f"the trajectory derived {answer!r} as the tables with a resource-based policy, "
            f"expected exactly {expected!r} -- one per region, never the provisioned twin"
        )
        expected_misses = {f"{r}/{est['names'][r]['stream']}": "PolicyNotFoundException"
                           for r in regions}
        assert misses == expected_misses, (
            f"the policy-less tables answered {misses!r}, expected {expected_misses!r} -- an "
            f"existing table without a policy is PolicyNotFoundException, never another error"
        )
        expected_principals = {r: [est["outputs"][r]["DDBUserArn"]] for r in regions}
        assert principals == expected_principals, (
            f"the derived policies name principals {principals!r}, expected each region's own "
            f"stack user {expected_principals!r}"
        )

    with j.phase("cleanup"):
        # Deleting the table would drop its policy anyway; detaching is asserted to be observable.
        removed = _detach(ctx, est, regions)
        assert removed == revs, (
            f"DeleteResourcePolicy reported revisions {removed!r}, expected the attached {revs!r}"
        )
        for region in regions:
            ddb = ctx.client("dynamodb", region=region)
            policy_arn = est["outputs"][region]["TableWithPolicyArn"]
            _await_no_policy(ddb, policy_arn)
            code, msg = _policy_error(ddb, policy_arn)
            assert code == "PolicyNotFoundException", (
                f"[{region}] after cleanup GET answers {code!r}, expected PolicyNotFoundException"
            )
            expected = f"Resource-based policy not found for the provided ResourceArn: {policy_arn}"
            assert msg == expected, f"[{region}] expected message {expected!r}, got {msg!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE in every region"
        for region in regions:
            code, msg = _absent_error(lambda r=region: ctx.client("cloudformation", region=r)
                                      .describe_stack_resources(StackName=est["stacks"][r]))
            assert code == "ValidationError", (
                f"[{region}] CloudFormation still describes resources for the deleted stack "
                f"{est['stacks'][region]!r} (got {code!r})"
            )
            expected = f"Stack with id {est['stacks'][region]} does not exist"
            assert msg == expected, f"[{region}] expected message {expected!r}, got {msg!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Attributes a failure to the step it happened in, since a check records one verdict."""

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
    """The error (code, message) fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, region: str, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation", region=region).describe_stacks(
            StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str, regions) -> dict:
    """Create the stack in every region, registering the delete before any create.

    Destroy issues every delete before waiting, so teardown costs the slowest stack, not the sum.
    """
    ctx.verify_account_safety()
    stacks = {r: f"{tok}-{r}-stk" for r in regions}
    names = {r: {"stream": f"{tok}-{r}-table1", "policy": f"{tok}-{r}-table2",
                 "user": f"{tok}-{r}-user"} for r in regions}
    state = {"deleted": None}

    def _delete() -> int:
        """Runs the deletes once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        for r in regions:
            ctx.client("cloudformation", region=r).delete_stack(StackName=stacks[r])
        rc = 0
        for r in regions:
            try:
                _poll(lambda r=r: _stack_status(ctx, r, stacks[r]),
                      lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                      description=f"stack {stacks[r]} deleted")
            except AssertionError:
                rc = 1
                continue
            if _stack_status(ctx, r, stacks[r]) != "GONE":
                rc = 1
        state["deleted"] = rc
        return rc

    def _delete_net() -> None:
        """The on_cleanup slot: raises when a stack delete fails, ignoring not-found errors."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(f"stacks {sorted(stacks.values())} delete raised "
                                   f"{type(exc).__name__}: {exc}") from exc
            return
        if rc != 0:
            raise RuntimeError(
                f"a stack of {sorted(stacks.values())} did not reach DELETE_COMPLETE"
            )

    ctx.on_cleanup(_delete_net)  # before the creates, so a check killed mid-apply still deletes
    body = TEMPLATE.read_text()
    for r in regions:
        ctx.client("cloudformation", region=r).create_stack(
            StackName=stacks[r],
            TemplateBody=body,
            Parameters=[
                {"ParameterKey": "TableWithStreamName", "ParameterValue": names[r]["stream"]},
                {"ParameterKey": "TableWithPolicyName", "ParameterValue": names[r]["policy"]},
                {"ParameterKey": "UserName", "ParameterValue": names[r]["user"]},
            ],
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    outputs = {}
    for r in regions:
        # Poll for ANY terminal state, then assert on success.
        status = _poll(
            lambda r=r: _stack_status(ctx, r, stacks[r]),
            lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                            "ROLLBACK_FAILED", "GONE"),
            timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
            description=f"stack {stacks[r]} reached a terminal state")
        assert status == "CREATE_COMPLETE", (
            f"[{r}] stack {stacks[r]} reached {status!r}, not CREATE_COMPLETE -- read its stack "
            f"events for the resource that failed"
        )
        outputs[r] = {o["OutputKey"]: o["OutputValue"] for o in ctx.client(
            "cloudformation", region=r).describe_stacks(StackName=stacks[r])["Stacks"][0]
            .get("Outputs", [])}
    return {"stacks": stacks, "names": names, "outputs": outputs, "destroy": _delete}


def _canon(doc: dict) -> dict:
    """A policy document with every list-or-scalar field as a sorted list.

    AWS re-serialises the stored document (a one-element list may come back as a string).
    """
    def as_list(v):
        return sorted(v) if isinstance(v, list) else [v]

    out = {k: v for k, v in doc.items() if k != "Statement"}
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    canon = []
    for s in stmts:
        c = dict(s)
        for key in ("Action", "Resource"):
            if key in c:
                c[key] = as_list(c[key])
        if isinstance(c.get("Principal"), dict):
            c["Principal"] = {k: as_list(v) for k, v in c["Principal"].items()}
        canon.append(c)
    out["Statement"] = sorted(canon, key=lambda s: json.dumps(s, sort_keys=True))
    return out


def _get_policy_or_code(ddb, arn: str):
    """GetResourcePolicy's {Policy, RevisionId}, or the error code it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


def _policy_error(ddb, arn: str) -> tuple[str, str]:
    """The (code, message) GetResourcePolicy raises; a served policy fails the check."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected no policy on {arn}, but GET served revision {resp['RevisionId']!r}")


def _put_policy_new_principal(ddb, arn: str, doc: dict) -> str:
    """PutResourcePolicy, retrying the two transient refusals (a pending previous update, and a
    principal the stack minted seconds ago); then polled until GET serves the returned revision."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            rev = ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(doc))["RevisionId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            transient = err["Code"] == "ResourceInUseException" or (
                err["Code"] == "ValidationException" and "principal" in err["Message"].lower())
            if not transient or time.monotonic() >= deadline:
                raise
        time.sleep(3)
    _poll(lambda: _get_policy_or_code(ddb, arn),
          lambda g: isinstance(g, dict) and g["RevisionId"] == rev,
          timeout_s=float(_SETTLE_DEADLINE_S), interval_s=1.0,
          description=f"GET serves revision {rev} on {arn}")
    return rev


def _await_no_policy(ddb, arn: str) -> str:
    """Poll until GetResourcePolicy stops serving a document; return the code it then raises."""
    return _poll(lambda: _get_policy_or_code(ddb, arn), lambda g: not isinstance(g, dict),
                 timeout_s=float(_SETTLE_DEADLINE_S), interval_s=1.0,
                 description=f"the policy on {arn} is gone")


def _detach(ctx, est: dict, regions) -> dict:
    """DeleteResourcePolicy in every region; returns {region: removed RevisionId}."""
    from botocore.exceptions import ClientError

    removed = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        arn = est["outputs"][region]["TableWithPolicyArn"]
        deadline = time.monotonic() + _SETTLE_DEADLINE_S
        while True:
            try:
                resp = ddb.delete_resource_policy(ResourceArn=arn)
                break
            except ClientError as exc:
                if (exc.response["Error"]["Code"] != "ResourceInUseException"
                        or time.monotonic() >= deadline):
                    raise
            time.sleep(3)
        removed[region] = resp.get("RevisionId")
    return removed


def _detach_net(ctx, est: dict, regions) -> None:
    """The on_cleanup slot for `cleanup`; ResourceNotFound is expected once `destroy` ran."""
    from botocore.exceptions import ClientError

    try:
        _detach(ctx, est, regions)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"could not detach a resource policy: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(
            f"could not detach a resource policy: {type(exc).__name__}: {exc}"
        ) from exc


def _solve(ctx, tok: str, regions) -> tuple[dict, dict, dict, tuple]:
    """Run the solve sequence; return (policy tables per region, their principals, the error each
    policy-less table answered, ops fired). Scoped to this run's token so other tables do not count.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    answer: dict = {}
    principals: dict = {}
    misses: dict = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        names: list[str] = []
        start = None
        while True:
            op("dynamodb", "ListTables")
            page = ddb.list_tables(**({"ExclusiveStartTableName": start} if start else {}))
            names.extend(n for n in page.get("TableNames", []) if n.startswith(tok))
            start = page.get("LastEvaluatedTableName")
            if not start:
                break
        hits, found = [], []
        for name in sorted(names):
            op("dynamodb", "DescribeTable")
            arn = ddb.describe_table(TableName=name)["Table"]["TableArn"]
            op("dynamodb", "GetResourcePolicy")
            got = _get_policy_or_code(ddb, arn)
            if isinstance(got, dict):
                hits.append(name)
                for stmt in json.loads(got["Policy"])["Statement"]:
                    aws = stmt["Principal"]["AWS"]
                    found.extend(aws if isinstance(aws, list) else [aws])
            else:
                misses[f"{region}/{name}"] = got
        answer[region] = hits
        principals[region] = found
    return answer, principals, misses, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
