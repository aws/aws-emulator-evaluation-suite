"""queue-read-credentials-refused-while-the-role-trust-names-another-farm."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-read-credentials-refused-while-the-role-trust-names-another-farm"
GROUP = "cross-service"
SERVICES = ["deadline", "sts"]

_TAGS = {"sim2real": "deadline-trust-farm-scope"}
# A well-formed farm id that this account never created.
_FOREIGN_FARM = "farm-" + "0" * 32
_TRUST_LEAD = "Could not sts:AssumeRole "
_TRUST_TAIL = (". Please check its trust policy to verify that it allows sts:AssumeRole by"
               " credentials.deadline.amazonaws.com")
_ROLE_ARN = re.compile(r"arn:aws:iam::\d{12}:role/[\w+=,.@-]+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _trust(account: str, farm_id: str, region: str) -> str:
    """A trust policy letting Deadline Cloud assume the role on behalf of one farm only."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["deadline.amazonaws.com",
                                      "credentials.deadline.amazonaws.com"]},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": account},
                "ArnEquals": {"aws:SourceArn":
                              f"arn:aws:deadline:{region}:{account}:farm/{farm_id}"},
            },
        }],
    })


def _drop_queue(dl, farm_id: str, queue_id: str) -> None:
    """DeleteQueue, then read until GetQueue reports the queue missing."""
    dl.delete_queue(farmId=farm_id, queueId=queue_id)
    for _ in range(15):
        try:
            dl.get_queue(farmId=farm_id, queueId=queue_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetQueue still answers 30 s after DeleteQueue")


def _new_queue(ctx, dl, farm_id: str, role_arn: str) -> str:
    """CreateQueue under the role, waiting out the role's trust reaching Deadline Cloud."""
    pause = 2.0
    for attempt in range(10):
        try:
            queue_id = dl.create_queue(farmId=farm_id, roleArn=role_arn, tags=_TAGS,
                                       displayName=ctx.unique_name("sim2real-xsvc-tq-"))["queueId"]
            assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), (
                f"CreateQueue returned a {len(queue_id)}-char queueId")
            return queue_id
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 12.0)
    raise AssertionError("CreateQueue never accepted the role")


def _read_outcome(dl, farm_id: str, queue_id: str):
    """``("ok", creds)`` from AssumeQueueRoleForRead, or ``(code, message)`` when refused."""
    try:
        creds = dl.assume_queue_role_for_read(farmId=farm_id, queueId=queue_id)["credentials"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "ok", creds


def _until(dl, farm_id: str, queue_id: str, want_ok: bool):
    """Repeat AssumeQueueRoleForRead with backoff until it is served (or refused) as wanted."""
    pause = 2.0
    got = None
    for _ in range(10):
        got = _read_outcome(dl, farm_id, queue_id)
        if (got[0] == "ok") == want_ok:
            return got
        time.sleep(pause)
        pause = min(pause * 1.6, 20.0)
    shown = "credentials" if got[0] == "ok" else got
    raise AssertionError(f"AssumeQueueRoleForRead never became {'served' if want_ok else 'refused'};"
                         f" last answer {shown!r}")


def _session_role(ctx, creds: dict) -> str:
    """The role name STS reports for ``creds``, from its assumed-role ARN."""
    sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                   "aws_secret_access_key": creds["secretAccessKey"],
                                   "aws_session_token": creds["sessionToken"]})
    arn = sts.get_caller_identity()["Arn"]
    head = f"arn:aws:sts::{ctx.account}:assumed-role/"
    assert arn.startswith(head), f"credentials resolve to an ARN of {len(arn)} chars outside {head!r}"
    return arn[len(head):].split("/", 1)[0]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deadline Cloud assumes a queue role with the farm as source ARN, so a trust policy naming
    another farm refuses AssumeQueueRoleForRead, and restoring the farm serves the role again.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/security-iam-service-roles.html
    """
    dl = ctx.client("deadline")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-tf-"),
                             tags=_TAGS)["farmId"]
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned a {len(farm_id)}-char farmId"
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-tr-")
    role_arn = iam.create_role(RoleName=role,
                               AssumeRolePolicyDocument=_trust(ctx.account, farm_id, ctx.region),
                               Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    queue_id = _new_queue(ctx, dl, farm_id, role_arn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(lambda: _drop_queue(dl, farm_id, queue_id),
                             "ResourceNotFoundException"))

    # Positive control: the farm-scoped trust serves a session of the queue role.
    _, creds = _until(dl, farm_id, queue_id, want_ok=True)
    assert _session_role(ctx, creds) == role, "read credentials are not a session of the queue role"

    iam.update_assume_role_policy(RoleName=role,
                                  PolicyDocument=_trust(ctx.account, _FOREIGN_FARM, ctx.region))
    code, message = _until(dl, farm_id, queue_id, want_ok=False)
    assert code == "AccessDeniedException", f"refusal was code {code!r}, expected AccessDeniedException"
    assert message.startswith(_TRUST_LEAD) and message.endswith(_TRUST_TAIL), (
        f"refusal text of {len(message)} chars is not the trust-policy form"
    )
    named = message[len(_TRUST_LEAD):len(message) - len(_TRUST_TAIL)]
    assert _ROLE_ARN.fullmatch(named) and named.endswith(f":role/{role}"), (
        f"refusal names a {len(named)}-char value, not the queue role's ARN"
    )

    queue = dl.get_queue(farmId=farm_id, queueId=queue_id)
    assert queue.get("roleArn") == role_arn, "the refused read changed the queue's role"

    iam.update_assume_role_policy(RoleName=role,
                                  PolicyDocument=_trust(ctx.account, farm_id, ctx.region))
    _, again = _until(dl, farm_id, queue_id, want_ok=True)
    assert _session_role(ctx, again) == role, "restored trust serves a session of another role"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
