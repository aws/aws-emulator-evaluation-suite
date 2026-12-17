"""list-harnesses-item-agrees-with-get-harness-across-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-harnesses-item-agrees-with-get-harness-across-update"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_SUMMARY_FIELDS = ("arn", "createdAt", "harnessId", "harnessName", "harnessVersion", "status", "updatedAt")
_MOVING = ("CREATING", "UPDATING", "DELETING")


def _settle(read, what, *, timeout_s=600.0):
    """Read until the status leaves CREATING/UPDATING/DELETING; raise naming the last status."""
    stop = time.monotonic() + timeout_s
    while True:
        value = read()
        if value["status"] not in _MOVING:
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {value['status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


def _summary_of(bac, harness_id):
    """This harness's ListHarnesses item, read over every page, or None when it is not listed."""
    for page in bac.get_paginator("list_harnesses").paginate():
        for item in page["harnesses"]:
            if item["harnessId"] == harness_id:
                return item
    return None


def _listed_like(bac, harness_id, detail, *, timeout_s=120.0):
    """Poll the listing until this harness's item carries ``detail``'s summary fields; raise if not."""
    want = {f: detail.get(f) for f in _SUMMARY_FIELDS}
    stop = time.monotonic() + timeout_s
    while True:
        item = _summary_of(bac, harness_id)
        got = None if item is None else {f: item.get(f) for f in _SUMMARY_FIELDS}
        if got == want:
            return got
        if time.monotonic() > stop:
            differ = sorted(f for f in _SUMMARY_FIELDS if got is None or got[f] != want[f])
            raise AssertionError(f"ListHarnesses item disagrees with GetHarness on {differ} "
                                 f"(listed: {item is not None})")
        time.sleep(2)


def _unlisted(bac, harness_id, *, timeout_s=120.0):
    """Poll the listing until this harness is no longer in it; raise if it stays."""
    stop = time.monotonic() + timeout_s
    while True:
        if _summary_of(bac, harness_id) is None:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"ListHarnesses still lists the deleted harness after {timeout_s:.0f}s")
        time.sleep(2)


def _remove_harness(bac, harness_id, *, timeout_s=600.0):
    """Delete the harness once it has settled and wait until GetHarness reports it absent."""
    stop = time.monotonic() + timeout_s
    asked = False
    while True:
        try:
            status = bac.get_harness(harnessId=harness_id)["harness"]["status"]
            if not asked and status not in _MOVING:
                bac.delete_harness(harnessId=harness_id)
                asked = True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"harness still present ({status!r}) after {timeout_s:.0f}s")
        time.sleep(2)


def _request_delete(bac, harness_id, *, wait_timeout_s=40.0):
    """Teardown: issue DeleteHarness once the harness has settled; raise when it never settles."""
    stop = time.monotonic() + wait_timeout_s
    while True:
        try:
            status = bac.get_harness(harnessId=harness_id)["harness"]["status"]
            if status == "DELETING":
                return
            if status not in _MOVING:
                bac.delete_harness(harnessId=harness_id)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"harness never settled for its delete; still {status!r}")
        time.sleep(2)


def _role_free(bac, harness_ids):
    """Raise while any harness using the role is still readable, so the role outlives it."""
    for harness_id in harness_ids:
        try:
            status = bac.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        raise AssertionError(f"execution role kept: its harness is still {status!r}")


def _execution_role(ctx, bac, harness_ids):
    """An execution role for the harness: AgentCore may assume it; it may write its runtime logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hlist-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    logs_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*"
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
             "Resource": logs_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{logs_arn}:log-stream:*"},
            {"Effect": "Allow", "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
             "Resource": "*"},
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: (_role_free(bac, harness_ids), iam.delete_role(RoleName=name)))
    iam.put_role_policy(RoleName=name, PolicyName="harness-runtime", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(lambda: (_role_free(bac, harness_ids),
                            iam.delete_role_policy(RoleName=name, PolicyName="harness-runtime")))
    return arn


def _harness_name(ctx):
    """A unique harness name within the [a-zA-Z][a-zA-Z0-9_]{0,39} grammar."""
    raw = ctx.unique_name("sim2realhlist")
    return "".join(c if c.isalnum() else "_" for c in raw)[:40]


def _create_with_role_retry(bac, **kwargs):
    """CreateHarness, retried while a just-created role is not yet assumable (bounded)."""
    for attempt in range(8):
        try:
            return bac.create_harness(**kwargs)["harness"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A harness's ListHarnesses item agrees with GetHarness on arn, createdAt, harnessId, harnessName,
    harnessVersion, status and updatedAt, both once it is READY and after UpdateHarness raises its
    version; once deleted it leaves the listing and GetHarness reports it not found.
    """
    bac = ctx.client("bedrock-agentcore-control")
    harness_ids: list = []
    role_arn = _execution_role(ctx, bac, harness_ids)
    name = _harness_name(ctx)

    created = _create_with_role_retry(
        bac, harnessName=name, executionRoleArn=role_arn, tags={"sim2real": CHECK})
    harness_id = created["harnessId"]
    harness_ids.append(harness_id)
    ctx.on_cleanup(lambda hid=harness_id: _request_delete(bac, hid))

    ready = _settle(lambda: bac.get_harness(harnessId=harness_id)["harness"], "new harness")
    assert ready["status"] == "READY", f"the new harness settled at {ready['status']!r}"
    assert ready["harnessName"] == name, f"GetHarness names the harness {ready['harnessName']!r}"
    assert ready["arn"] == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:harness/{harness_id}", (
        "GetHarness arn is not the harness ARN for this account, Region and id"
    )
    _listed_like(bac, harness_id, ready)

    bac.update_harness(harnessId=harness_id, systemPrompt=[{"text": "Answer in one short sentence."}])
    updated = _settle(lambda: bac.get_harness(harnessId=harness_id)["harness"], "updated harness")
    assert updated["status"] == "READY", f"the updated harness settled at {updated['status']!r}"
    assert int(updated["harnessVersion"]) > int(ready["harnessVersion"]), (
        f"harnessVersion went {ready['harnessVersion']!r} -> {updated['harnessVersion']!r}"
    )
    assert updated["updatedAt"] > ready["updatedAt"], "updatedAt did not advance on UpdateHarness"
    assert updated["createdAt"] == ready["createdAt"], "createdAt changed on UpdateHarness"
    _listed_like(bac, harness_id, updated)

    _remove_harness(bac, harness_id)
    try:
        bac.get_harness(harnessId=harness_id)
        raise AssertionError("GetHarness still answers for the deleted harness")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    assert got == ("ResourceNotFoundException", f"Agent with name {harness_id} not found."), (
        f"GetHarness on the deleted harness gave {got!r}"
    )
    _unlisted(bac, harness_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
