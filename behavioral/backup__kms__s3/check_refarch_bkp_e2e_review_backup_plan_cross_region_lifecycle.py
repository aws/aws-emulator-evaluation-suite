"""refarch-bkp-e2e-review-backup-plan-cross-region-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "refarch-bkp-e2e-review-backup-plan-cross-region-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["backup", "kms", "s3"]

#: Four phases, in order.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-backup-plan-s3" / "template.json"

# The fixed call sequence for review-backup-plan-cross-region. Ops are SDK operation names, not
# CLI argv: the same `aws backup get-backup-plan` emits different bytes across CLI versions.
# `UPSTREAM_ARGV` is reference only and is never executed.

#: The sequence the solve phase fires, in order.
TRAJECTORY_OPS = (
    "backup.GetBackupPlan",
    "backup.ListBackupSelections",
    "backup.GetBackupSelection",
    "backup.DescribeBackupVault",
    "kms.ListAliases",
    "s3.GetBucketVersioning",
    "s3.GetBucketEncryption",
)

#: The reference CLI script, verbatim in shape and never executed. Note it reads
#: `BackupPlan.Rules[0]` and `BackupSelectionsList[0]` positionally, which is why the derivation the
#: check asserts pins the CARDINALITY first.
TRAJECTORY_UPSTREAM_ARGV = (
    ("aws", "backup", "get-backup-plan", "--backup-plan-id", "$PLAN_ID",
     "--query", "length(BackupPlan.Rules)"),
    ("aws", "backup", "get-backup-plan", "--backup-plan-id", "$PLAN_ID", "--query",
     "BackupPlan.Rules[0].[RuleName,ScheduleExpression,Lifecycle.DeleteAfterDays,"
     "StartWindowMinutes,CompletionWindowMinutes]"),
    ("aws", "backup", "list-backup-selections", "--backup-plan-id", "$PLAN_ID",
     "--query", "BackupSelectionsList[0].SelectionId"),
    ("aws", "backup", "get-backup-selection", "--backup-plan-id", "$PLAN_ID",
     "--selection-id", "$SEL_ID",
     "--query", "BackupSelection.ListOfTags[0].[ConditionType,ConditionKey,ConditionValue]"),
    ("aws", "backup", "describe-backup-vault", "--backup-vault-name", "$VAULT_NAME",
     "--query", "[EncryptionKeyArn,Locked]"),
    ("aws", "kms", "list-aliases", "--key-id", "$KEY_ARN", "--query", "Aliases[0].AliasName"),
    ("aws", "s3api", "get-bucket-versioning", "--bucket", "$BUCKET_NAME", "--query", "Status"),
    ("aws", "s3api", "get-bucket-encryption", "--bucket", "$BUCKET_NAME", "--query",
     "ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm"),
)

_STACK_DEADLINE_S = 900  # deploy + solve + cleanup + destroy, polled


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A Backup plan deployed through CloudFormation answers the review questions with the same
    service defaults as a direct plan, its versioned bucket empties, and the stack destroys
    cleanly, leaving neither the stack's resources nor the vault describable.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["bucket"] and est["vault"] and est["plan"] and est["rule"], (
            f"the stack must output the bucket, the vault and the plan id, it output {est!r}"
        )
        assert est["bucket"].endswith("-bucket") and est["vault"].endswith("-vault"), (
            f"the deployed names must come from the check's own prefix, got {est!r}"
        )

    with j.phase("solve"):
        # The object exists so that phase 3 has something to undo -- and so the bucket is a real
        # backup subject rather than an empty shell.
        ctx.client("s3").put_object(
            Bucket=est["bucket"], Key="orders/2026-09-13.json", Body=b'{"orders": 3}'
        )
        answer, _ = _solve(ctx, est)

        # the task's three questions, answered off the DEPLOYED estate
        assert answer["rule_count"] == 1, (
            f"the deployed plan must carry exactly one rule, it carries {answer['rule_count']}"
        )
        assert answer["rule_name"] == est["rule"], (
            f"the rule's name came back {answer['rule_name']!r}, the stack output "
            f"{est['rule']!r} -- the name CloudFormation derived from the template must be the "
            f"name AWS Backup stores"
        )
        assert answer["schedule"] == "cron(0 0 * * ? *)", (
            f"the schedule came back {answer['schedule']!r}"
        )
        assert answer["delete_after_days"] == 35, (
            f"retention came back {answer['delete_after_days']!r} days, the template declared 35"
        )
        assert (answer["start_window"], answer["completion_window"]) == (480, 10080), (
            f"a plan deployed through CloudFormation must inherit the SAME service defaults as one "
            f"created directly -- 480/10080 -- got "
            f"{(answer['start_window'], answer['completion_window'])!r}"
        )
        assert "MoveToColdStorageAfterDays" not in answer["lifecycle"], (
            f"no cold-storage transition was declared, so none may appear: {answer['lifecycle']!r}"
        )
        assert answer["copy_actions"] == [], (
            f"the deployed plan has NO cross-region copy -- that is the task's open question, not "
            f"its current state; got {answer['copy_actions']!r}"
        )
        assert answer["selection_count"] == 1, (
            f"the plan must have exactly one selection, it has {answer['selection_count']}"
        )
        assert answer["tag_condition"] == {
            "ConditionType": "STRINGEQUALS", "ConditionKey": "daily-backup",
            "ConditionValue": "true",
        }, f"the selection must select by tag; it reports {answer['tag_condition']!r}"
        assert answer["selection_resources"] == [], (
            f"a tag selection lists no explicit resources, it lists "
            f"{answer['selection_resources']!r}"
        )
        assert answer["vault_locked"] is False, (
            f"the vault must report itself unlocked -- a locked vault is what would block adding a "
            f"copy rule; got {answer['vault_locked']!r}"
        )
        assert answer["vault_key_alias"] == "alias/aws/backup", (
            f"the vault's key must resolve in KMS to the AWS-managed Backup alias, got "
            f"{answer['vault_key_alias']!r}"
        )
        assert answer["bucket_versioning"] == "Enabled", (
            f"AWS Backup requires S3 versioning, and the deployed bucket reports "
            f"{answer['bucket_versioning']!r}"
        )
        assert answer["bucket_sse"] == "AES256", (
            f"the bucket's default encryption came back {answer['bucket_sse']!r}"
        )

    with j.phase("cleanup"):
        # The template has no autoDeleteObjects, so the versioned bucket must be emptied of versions
        # AND delete markers or the stack delete fails on it.
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the backup bucket"
        assert _list_keys(ctx, est["bucket"]) == [], (
            "the bucket still lists keys after cleanup, so destroy would fail on it"
        )
        assert _versions(ctx, est["bucket"]) == 0, (
            "the bucket still holds object versions or delete markers after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}, expected {want!r}) -- the delete did not release them"
        )
        # the vault is the one resource whose deletion Backup could refuse, so read it directly too
        vault_got = _absent_code(
            lambda: ctx.client("backup").describe_backup_vault(BackupVaultName=est["vault"])
        )
        vault_want = ("AccessDeniedException", "Insufficient privileges to perform this action.")
        assert vault_got == vault_want, (
            f"a deleted vault answers DescribeBackupVault with AccessDeniedException (measured -- "
            f"NOT ResourceNotFoundException); got {vault_got!r}, expected {vault_want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records one verdict per check."""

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


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _solve(ctx, est: dict) -> tuple[dict, tuple[str, ...]]:
    """The fixed review call sequence. Returns the derived answer and the ops that actually fired."""
    backup, kms, s3 = ctx.client("backup"), ctx.client("kms"), ctx.client("s3")
    fired: list[str] = []

    fired.append("backup.GetBackupPlan")
    plan = backup.get_backup_plan(BackupPlanId=est["plan"])["BackupPlan"]
    rules = plan["Rules"]
    rule = rules[0]

    fired.append("backup.ListBackupSelections")
    selections = backup.list_backup_selections(BackupPlanId=est["plan"])["BackupSelectionsList"]

    fired.append("backup.GetBackupSelection")
    selection = backup.get_backup_selection(
        BackupPlanId=est["plan"], SelectionId=selections[0]["SelectionId"]
    )["BackupSelection"]

    fired.append("backup.DescribeBackupVault")
    vault = backup.describe_backup_vault(BackupVaultName=est["vault"])

    fired.append("kms.ListAliases")
    aliases = [a["AliasName"] for a in kms.list_aliases(KeyId=vault["EncryptionKeyArn"])["Aliases"]]

    fired.append("s3.GetBucketVersioning")
    versioning = s3.get_bucket_versioning(Bucket=est["bucket"]).get("Status")

    fired.append("s3.GetBucketEncryption")
    sse = (s3.get_bucket_encryption(Bucket=est["bucket"])["ServerSideEncryptionConfiguration"]
           ["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"])

    answer = {
        "rule_count": len(rules),
        "rule_name": rule["RuleName"],
        "schedule": rule["ScheduleExpression"],
        "lifecycle": rule["Lifecycle"],
        "delete_after_days": rule["Lifecycle"].get("DeleteAfterDays"),
        "start_window": rule.get("StartWindowMinutes"),
        "completion_window": rule.get("CompletionWindowMinutes"),
        "copy_actions": rule.get("CopyActions") or [],
        "selection_count": len(selections),
        "tag_condition": selection["ListOfTags"][0],
        "selection_resources": selection.get("Resources"),
        "vault_locked": vault.get("Locked"),
        "vault_key_alias": aliases[0] if aliases else None,
        "bucket_versioning": versioning,
        "bucket_sse": sse,
    }
    return answer, tuple(fired)


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-bkp-e2e-")
    prefix = ctx.unique_name("sim2real-bkp-est-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by stack state, so the cleanup net is a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=600.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix}],
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real", "Value": "refarch-bkp"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=600.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    # the bucket outlives a failed destroy, so give it its own net as well
    if outs.get("BucketName"):
        ctx.on_cleanup(lambda: _empty(ctx, outs["BucketName"]))
    return {
        "stack": stack,
        "bucket": outs.get("BucketName", ""),
        "vault": outs.get("BackupVaultName", ""),
        "plan": outs.get("BackupPlanId", ""),
        "rule": outs.get("RuleName", ""),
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


def _list_keys(ctx, bucket: str) -> list[str]:
    """Paginated: the account may hold other objects, so page one is not the answer."""
    from botocore.exceptions import ClientError

    keys: list[str] = []
    try:
        for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys.extend(o["Key"] for o in page.get("Contents") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "404"):
            return []
        raise
    return sorted(keys)


def _versions(ctx, bucket: str) -> int:
    from botocore.exceptions import ClientError

    total = 0
    try:
        for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
            total += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "404"):
            return 0
        raise
    return total


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains.

    NoSuchBucket is NOT a failure: the net also runs after phase 4 removed the bucket. Any other
    error raises.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "404"):
            return 0
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
