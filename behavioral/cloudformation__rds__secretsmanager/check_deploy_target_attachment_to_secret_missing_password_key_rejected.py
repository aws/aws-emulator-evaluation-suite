"""deploy-target-attachment-to-secret-missing-password-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-target-attachment-to-secret-missing-password-key-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "rds", "secretsmanager"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1200.0  # per stack: a DB instance in the stack deletes for several minutes
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific ----

_USER = "probe"
_SKIP_CHARS = "\"@/\\'"
_PW_LEN = 24
_TAGS = [{"Key": "sim2real", "Value": "secret-attachment-missing-password"}]
_ARN_SECRET = re.compile(
    r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$"
)
_MISSING_KEYS = 'The keys "username" and "password" must exist in the secret to attach a target.'


def _budget_s(ctx, reserve_s, floor_s):
    """Seconds a wait may use: what the runner leaves minus ``reserve_s``, never below the floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _drop_subnet_group(rds, name, timeout_s=600.0):
    """Delete the DB subnet group, waiting while a deleting instance still holds it."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _purge_secret(sm, name):
    """Remove a secret by name at once; a secret already gone is nothing to do."""
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _template(conn_secret, user_secret, db_id, subnet_group):
    db_props = {
        "DBInstanceIdentifier": db_id,
        "DBSubnetGroupName": subnet_group,
        "Engine": "mysql",
        "DBInstanceClass": "db.t3.micro",
        "AllocatedStorage": "20",
        "MasterUsername": {"Fn::Sub": "{{resolve:secretsmanager:${ConnSecret}:SecretString:username}}"},
        "MasterUserPassword": {
            "Fn::Sub": "{{resolve:secretsmanager:${ConnSecret}:SecretString:password}}"
        },
        "BackupRetentionPeriod": 0,
        "DeleteAutomatedBackups": True,
        "DeletionProtection": False,
        "MultiAZ": False,
        "PubliclyAccessible": False,
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ConnSecret": {"Type": "AWS::SecretsManager::Secret", "Properties": {
                "Name": conn_secret,
                "GenerateSecretString": {
                    "SecretStringTemplate": json.dumps({"username": _USER}),
                    "GenerateStringKey": "password",
                    "ExcludeCharacters": _SKIP_CHARS,
                    "PasswordLength": _PW_LEN,
                },
            }},
            "UserOnlySecret": {"Type": "AWS::SecretsManager::Secret", "Properties": {
                "Name": user_secret,
                "SecretString": json.dumps({"username": _USER}),
            }},
            # DependsOn the user-only secret so a rollback removes the instance before that
            # secret, which keeps the secret readable while the failed attachment is examined.
            "Db": {"Type": "AWS::RDS::DBInstance", "DeletionPolicy": "Delete",
                   "DependsOn": ["UserOnlySecret"], "Properties": db_props},
            "ConnAttachment": {"Type": "AWS::SecretsManager::SecretTargetAttachment",
                               "Properties": {"SecretId": {"Ref": "ConnSecret"},
                                              "TargetId": {"Ref": "Db"},
                                              "TargetType": "AWS::RDS::DBInstance"}},
            # Held until the check signals it, so the attached secret is read before rollback
            # removes its connection fields.
            "Gate": {"Type": "AWS::CloudFormation::WaitCondition", "DependsOn": ["ConnAttachment"],
                     "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT15M"}}},
            "UserOnlyAttachment": {"Type": "AWS::SecretsManager::SecretTargetAttachment",
                                   "DependsOn": ["Gate"],
                                   "Properties": {"SecretId": {"Ref": "UserOnlySecret"},
                                                  "TargetId": {"Ref": "Db"},
                                                  "TargetType": "AWS::RDS::DBInstance"}},
        },
    })


def _resource(cf, stack_id, logical_id):
    rows = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r for r in rows}.get(logical_id)


def _poll(fn, done, timeout_s, what):
    """Read ``fn()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = fn()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {timeout_s:.0f}s: {value!r}")
        time.sleep(2)


def _secret_json(sm, arn):
    return json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])


def _stages(sm, arn):
    versions, token = [], None
    while True:
        page = sm.list_secret_version_ids(SecretId=arn, **({"NextToken": token} if token else {}))
        versions.extend(page.get("Versions", []))
        token = page.get("NextToken")
        if not token:
            break
    return sorted(sorted(v.get("VersionStages", [])) for v in versions)


# An RDS instance provisions and deletes for several minutes each, so this check runs long.
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A SecretTargetAttachment to a secret with no password key fails and the stack rolls back,
    the secret gaining no connection fields, while a sibling attachment to a full secret merges them.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secrettargetattachment.html
    """
    cf = ctx.client("cloudformation")
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")

    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-xsvc-stanopw-sng-")
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, subnet_group))
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real attachment network",
        SubnetIds=net.subnet_ids,
        Tags=_TAGS,
    )

    db_id = ctx.unique_name("sim2real-xsvc-stanopw-db-")
    conn_secret = ctx.unique_name("sim2real-xsvc-stanopw-conn-")
    user_secret = ctx.unique_name("sim2real-xsvc-stanopw-user-")
    # Backstops behind the stack delete (LIFO): neither secret may outlive the check.
    ctx.on_cleanup(lambda: _purge_secret(sm, conn_secret))
    ctx.on_cleanup(lambda: _purge_secret(sm, user_secret))
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-stanopw-stack-"),
                            _template(conn_secret, user_secret, db_id, subnet_group))

    # The control attachment lands once the instance is available; the gate then holds the stack.
    def gate_or_stop():
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        return status, _resource(cf, stack_id, "Gate")

    status, gate = _poll(gate_or_stop, lambda v: v[1] is not None or v[0] != "CREATE_IN_PROGRESS",
                         _budget_s(ctx, 900.0, 300.0), "the gate after the control attachment")
    assert gate is not None, (
        f"the stack went {status!r} before the gate: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    found = {k: _resource(cf, stack_id, k) for k in ("ConnSecret", "UserOnlySecret", "Db",
                                                       "ConnAttachment")}
    states = {k: (r or {}).get("ResourceStatus") for k, r in found.items()}
    assert states == dict.fromkeys(found, "CREATE_COMPLETE"), f"before the gate: {states!r}"
    conn_arn = found["ConnSecret"]["PhysicalResourceId"]
    user_arn = found["UserOnlySecret"]["PhysicalResourceId"]
    for arn in (conn_arn, user_arn):
        assert _ARN_SECRET.match(arn), f"a secret's physical id is not a secret ARN: {arn!r}"
    assert found["Db"]["PhysicalResourceId"] == db_id, (
        f"the instance's physical id {found['Db']['PhysicalResourceId']!r} != {db_id!r}"
    )

    instances = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"]
    assert len(instances) == 1, f"DescribeDBInstances by identifier returned {len(instances)}"
    inst = instances[0]
    seen = (inst["DBInstanceStatus"], inst["Engine"], inst["DBInstanceClass"],
            inst["DBSubnetGroup"]["DBSubnetGroupName"], inst["MasterUsername"],
            inst["PubliclyAccessible"])
    assert seen == ("available", "mysql", "db.t3.micro", subnet_group, _USER, False), (
        f"the instance reads {seen!r}"
    )

    # Control: the full secret now carries the instance's connection fields.
    merged = _secret_json(sm, conn_arn)
    password = merged.get("password", "")
    assert len(password) == _PW_LEN and not set(password) & set(_SKIP_CHARS), (
        f"the generated password has {len(password)} characters or an excluded one"
    )
    want = {"username": _USER, "password": password, "engine": "mysql",
            "host": inst["Endpoint"]["Address"], "port": inst["Endpoint"]["Port"],
            "dbInstanceIdentifier": db_id}
    assert merged == want, (
        f"the attached secret has keys {sorted(merged)!r}, "
        f"{ {k: v for k, v in merged.items() if k != 'password'}!r}"
    )
    before = _secret_json(sm, user_arn)
    assert before == {"username": _USER}, f"the user-only secret reads {before!r}"

    cf.signal_resource(StackName=stack_id, LogicalResourceId="Gate",
                       UniqueId="control-read", Status="SUCCESS")

    # The refused attachment: read the user-only secret while the rollback removes the instance.
    _poll(lambda: [e for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "UserOnlyAttachment"
                   and e["ResourceStatus"] == "CREATE_FAILED"],
          bool, _budget_s(ctx, 840.0, 120.0), "the user-only attachment's CREATE_FAILED")
    during = _secret_json(sm, user_arn)
    assert during == {"username": _USER}, (
        f"after the refused attachment the user-only secret has keys {sorted(during)!r}"
    )
    stages = _stages(sm, user_arn)
    assert stages == [["AWSCURRENT"]], f"the user-only secret's versions: {stages!r}"

    status = wait_stack(cf, stack_id, timeout_s=_budget_s(ctx, 120.0, 120.0))
    events = stack_events(cf, stack_id)
    assert status == "ROLLBACK_COMPLETE", f"stack ended {status!r}: {decisive_rows(events)!r}"
    got = handler_reason(failed_reason(events, "UserOnlyAttachment"), ctx.account,
                         user_secret, db_id)
    assert got == (_MISSING_KEYS, "InvalidRequest"), f"the attachment failed with {got!r}"
    order = [("ConnAttachment", "CREATE_COMPLETE"), ("Gate", "CREATE_COMPLETE"),
             ("UserOnlyAttachment", "CREATE_FAILED"), ("Db", "DELETE_COMPLETE"),
             ("UserOnlySecret", "DELETE_COMPLETE")]
    rows = decisive_rows(events, "ConnAttachment", "Gate", "UserOnlyAttachment", "Db",
                         "UserOnlySecret")
    assert is_subsequence(order, rows), f"stack events ran {rows!r}, expected order {order!r}"

    # The rollback leaves neither the instance nor either secret.
    expect_error(lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id),
                 "DBInstanceNotFound", f"DBInstance {db_id} not found.")
    for arn in (conn_arn, user_arn):
        expect_error(lambda a=arn: sm.describe_secret(SecretId=a), "ResourceNotFoundException",
                     "Secrets Manager can't find the specified secret.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
