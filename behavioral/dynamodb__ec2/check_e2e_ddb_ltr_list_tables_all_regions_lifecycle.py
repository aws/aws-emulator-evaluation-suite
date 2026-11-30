"""e2e-ddb-ltr-list-tables-all-regions-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-ltr-list-tables-all-regions-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation only deploys and destroys the tables; it is not what is under test.
SERVICES = ["dynamodb", "ec2"]

#: Execution order, entered through `with` blocks.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-ltr-regional-tables" / "template.json"

#: Stack poll budget in seconds; two stacks created and deleted in two regions plus a sweep of
#: every enabled region do not fit 300 s reliably.
_STACK_DEADLINE_S = 600


#: The solve sequence as AWS CLI commands, not executed: enumerate enabled regions, list every table
#: in each, keep those DescribeTable reports ACTIVE (ListTables still returns a table being deleted).
_TRAJ_UPSTREAM_ARGV = (
    ("aws", "ec2", "describe-regions", "--region", "us-east-1", "--query", "Regions[].RegionName"),
    ("aws", "dynamodb", "list-tables", "--region", "$REGION", "--query", "TableNames"),
    ("aws", "dynamodb", "describe-table", "--region", "$REGION", "--table-name", "$T",
     "--query", "Table.TableStatus"),
)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """One template deployed to two regions yields region-named tables (a Condition keeps one out of
    the secondary), an enabled-regions sweep derives exactly 3 + 2 ACTIVE tables, the resource
    policy is observably removable, and both destroyed stacks stay gone after a repeat DeleteStack.
    """
    # region literals: the cross-region pair needs a second, distinct region; either of the two
    # always-on commercial regions is valid, so pick whichever is not ctx.region.
    primary, secondary = ctx.region, ("us-east-1" if ctx.region != "us-east-1" else "us-west-2")
    # Table names are unique per account and region; the unique Prefix feeds the template's
    # Fn::Sub so the derived names stay under test.
    prefix = ctx.unique_name("sim2real-scn-ltr-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        stacks = _deploy_estate(ctx, prefix, {primary: "true", secondary: "false"})
        want = {
            primary: sorted([f"{prefix}-table1-{primary}", f"{prefix}-table2-{primary}",
                             f"{prefix}-table-{primary}"]),
            secondary: sorted([f"{prefix}-table1-{secondary}", f"{prefix}-table2-{secondary}"]),
        }
        for region, est in stacks.items():
            outs = est["outputs"]
            got = sorted(v for k, v in outs.items() if k.endswith("Name"))
            assert got == want[region], (
                f"the {region} stack's table outputs are {got!r}, expected {want[region]!r} -- the "
                f"Condition must keep StandaloneTableName out of the secondary region"
            )
            ddb = ctx.client("dynamodb", region=region)
            prov = ddb.describe_table(TableName=outs["TableWithStreamName"])["Table"]
            # Real AWS omits BillingModeSummary; the modeled optional PROVISIONED one is accepted.
            assert (
                prov["ProvisionedThroughput"]["ReadCapacityUnits"] == 5
                and "BillingModeSummary" not in prov
            ) or (
                prov["ProvisionedThroughput"]["ReadCapacityUnits"] == 5
                and (prov.get("BillingModeSummary") or {}).get("BillingMode") == "PROVISIONED"
            ), (
                f"{region} TableWithStream is {prov['ProvisionedThroughput']!r} / "
                f"{prov.get('BillingModeSummary')!r}, expected PROVISIONED 5/5 with no billing "
                f"summary or a PROVISIONED one"
            )
            od = ddb.describe_table(TableName=outs["TableWithPolicyName"])["Table"]
            assert (od.get("BillingModeSummary") or {}).get("BillingMode") == "PAY_PER_REQUEST", (
                f"{region} TableWithPolicy reports {od.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
            )
            assert outs["TableWithPolicyArn"] == od["TableArn"] and od["TableArn"].split(":")[3] == region, (
                f"{region} TableWithPolicyArn output {outs['TableWithPolicyArn']!r} disagrees with "
                f"DescribeTable's {od['TableArn']!r} or names the wrong region"
            )
        # The resource policy is applied out of band, not by the template.
        policies = _Policies(ctx)
        ctx.on_cleanup(policies.delete_all_net)  # net for phase 3, BEFORE the puts
        for region, est in stacks.items():
            policies.put(region, est["outputs"]["TableWithPolicyArn"])
        for region, rev in policies.read_all().items():
            assert rev == policies.revisions[region], (
                f"{region} GetResourcePolicy reports RevisionId {rev!r}, the put returned "
                f"{policies.revisions[region]!r}"
            )

    with j.phase("solve"):
        inventory = _solve(ctx)
        assert primary in inventory and secondary in inventory, (
            f"the enabled-region sweep covered {sorted(inventory)!r}, which omits {primary!r} or {secondary!r}"
        )
        mine = {r: sorted(n for n in names if n.startswith(prefix)) for r, names in inventory.items()}
        assert mine[primary] == want[primary], (
            f"the inventory derives {mine[primary]!r} in {primary}, expected {want[primary]!r}"
        )
        assert mine[secondary] == want[secondary], (
            f"the inventory derives {mine[secondary]!r} in {secondary}, expected {want[secondary]!r}"
        )
        stray = {r: ns for r, ns in mine.items() if ns and r not in (primary, secondary)}
        assert stray == {}, f"tables of this estate appear in regions it never deployed to: {stray!r}"
        for region, names in mine.items():
            wrong = [n for n in names if not n.endswith(f"-{region}")]
            assert wrong == [], f"{region} holds tables named for another region: {wrong!r}"
        total = sum(len(ns) for ns in mine.values())
        assert total == len(want[primary]) + len(want[secondary]) == 5, (
            f"the all-regions total for this estate is {total!r}, expected 5 (3 + 2)"
        )

    with j.phase("cleanup"):
        # Deleting a table drops its policy anyway; this removal is graded so it must be observable.
        assert policies.delete_all() is True, "cleanup could not delete every resource policy"
        for region, gone in policies.absent_all().items():
            assert gone == "PolicyNotFoundException", (
                f"{region} GetResourcePolicy after the delete raised {gone!r}; the policy is still attached"
            )

    with j.phase("destroy"):
        for region, est in stacks.items():
            assert est["destroy"]() == 0, f"the {region} stack did not reach DELETE_COMPLETE"
        for region, est in stacks.items():
            # By stack NAME: the StackId ARN form still describes a deleted stack's resources.
            got = _absence(lambda e=est, r=region: ctx.client("cloudformation", region=r)
                           .describe_stack_resources(StackName=e["stack"]))
            want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
            assert got == want, (
                f"CloudFormation in {region} must refuse to describe resources for the deleted "
                f"stack: expected {want!r}, got {got!r}"
            )
            # DeleteStack on the name of a deleted stack succeeds and changes nothing.
            est["cfn"].delete_stack(StackName=est["stack"])
            assert _stack_status(est["cfn"], est["stack"]) == "GONE", (
                f"a second DeleteStack of the {region} stack revived {est['stack']!r}"
            )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Attributes a failure to the PHASES entry it happened in, as a check yields one verdict."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absence(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, prefix: str, regions: dict[str, str]) -> dict:
    """Apply the template once per region (concurrently); destroy registered BEFORE each apply."""
    ctx.verify_account_safety()
    body = TEMPLATE.read_text()
    out: dict[str, dict] = {}
    for region, standalone in regions.items():
        cfn = ctx.client("cloudformation", region=region)
        stack = ctx.unique_name("sim2real-scn-ltr-stack-")
        state: dict = {"deleted": None}

        def _delete(cfn=cfn, stack=stack, state=state) -> int:
            """Idempotent-once by STATE, not structure."""
            if state["deleted"] is not None:
                return state["deleted"]
            cfn.delete_stack(StackName=stack)
            try:
                _poll(lambda: _stack_status(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
            except AssertionError:
                state["deleted"] = 1
                return 1
            state["deleted"] = 0 if _stack_status(cfn, stack) == "GONE" else 1
            return state["deleted"]

        def _delete_net(_delete=_delete, stack=stack, region=region) -> None:
            try:
                rc = _delete()
            except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
                teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
                if (
                    not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
                ):
                    raise RuntimeError(
                        f"stack {stack} ({region}) delete raised {type(exc).__name__}: {exc}"
                    ) from exc
                return
            if rc != 0:
                raise RuntimeError(f"stack {stack} ({region}) did not reach DELETE_COMPLETE")

        ctx.on_cleanup(_delete_net)  # BEFORE the create
        cfn.create_stack(StackName=stack, TemplateBody=body, Parameters=[
            {"ParameterKey": "Prefix", "ParameterValue": prefix},
            {"ParameterKey": "IncludeStandalone", "ParameterValue": standalone},
        ], Tags=[{"Key": "sim2real-check", "Value": CHECK}])
        out[region] = {"stack": stack, "cfn": cfn, "destroy": _delete}

    for region, est in out.items():
        status = _poll(lambda e=est: _stack_status(e["cfn"], e["stack"]),
                       lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                       "ROLLBACK_FAILED", "GONE"),
                       timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                       description=f"stack {est['stack']} ({region}) reached a terminal state")
        assert status == "CREATE_COMPLETE", (
            f"stack {est['stack']} in {region} reached {status!r}, not CREATE_COMPLETE -- read its "
            f"stack events for the resource that failed"
        )
        est["outputs"] = {o["OutputKey"]: o["OutputValue"] for o in
                          est["cfn"].describe_stacks(StackName=est["stack"])["Stacks"][0].get("Outputs", [])}
    return out


class _Policies:
    """Per-region table resource policies: put in deploy, deleted in cleanup.

    One idempotent delete with two call sites: graded in `cleanup`, and the never-raising net.
    """

    def __init__(self, ctx) -> None:
        self.ctx, self.arns, self.revisions, self._deleted = ctx, {}, {}, False

    def _ddb(self, region: str):
        return self.ctx.client("dynamodb", region=region)

    def put(self, region: str, arn: str) -> None:
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{self.ctx.account}:root"},
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem"],
            "Resource": arn}]}
        self.arns[region] = arn
        self.revisions[region] = self._ddb(region).put_resource_policy(
            ResourceArn=arn, Policy=json.dumps(doc))["RevisionId"]

    def _rev(self, region: str):
        from botocore.exceptions import ClientError

        try:
            return self._ddb(region).get_resource_policy(ResourceArn=self.arns[region])["RevisionId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "PolicyNotFoundException":
                return None
            raise

    def read_all(self) -> dict:
        """The policy put is applied asynchronously; poll each read until it is visible."""
        return {r: _poll(lambda r=r: self._rev(r), lambda v: v is not None, timeout_s=120.0,
                         description=f"the {r} resource policy is readable")
                for r in self.arns}

    def delete_all(self) -> bool:
        from botocore.exceptions import ClientError

        if self._deleted:
            return True
        for region, arn in self.arns.items():
            def _try(region=region, arn=arn) -> bool:
                try:
                    self._ddb(region).delete_resource_policy(ResourceArn=arn)
                    return True
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceInUseException":  # a previous policy update still pending
                        return False
                    if code == "PolicyNotFoundException":  # already gone: nothing to delete
                        return True
                    if code == "ResourceNotFoundException":  # the table itself is gone (net path)
                        return True
                    raise
            _poll(_try, lambda ok: ok, timeout_s=120.0,
                  description=f"DeleteResourcePolicy in {region} accepted")
        self._deleted = True
        return True

    def absent_all(self) -> dict:
        return {r: ("PolicyNotFoundException" if _poll(lambda r=r: self._rev(r), lambda v: v is None,
                                                       timeout_s=120.0,
                                                       description=f"the {r} policy is gone") is None
                    else "still-attached")
                for r in self.arns}

    def delete_all_net(self) -> None:
        try:
            self.delete_all()
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"resource policy delete raised {type(exc).__name__}: {exc}"
                ) from exc


def _status(ddb, name: str) -> str:
    """A listed table can finish deleting before it is described; that is "not ACTIVE", not a crash."""
    from botocore.exceptions import ClientError

    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _solve(ctx) -> dict:
    """Run the solve sequence: {enabled region: [ACTIVE table names]}."""
    regions = sorted(r["RegionName"] for r in ctx.client("ec2").describe_regions()["Regions"])
    inventory: dict[str, list[str]] = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        listed: list[str] = []
        kw: dict = {}
        while True:
            page = ddb.list_tables(**kw)
            listed.extend(page.get("TableNames") or [])
            if not page.get("LastEvaluatedTableName"):
                break
            kw["ExclusiveStartTableName"] = page["LastEvaluatedTableName"]
        active = []
        for name in listed:
            if _status(ddb, name) == "ACTIVE":
                active.append(name)
        inventory[region] = active
    return inventory


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
