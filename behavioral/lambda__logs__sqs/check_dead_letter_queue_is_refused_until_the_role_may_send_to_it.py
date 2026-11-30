"""dead-letter-queue-is-refused-until-the-role-may-send-to-it."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-queue-is-refused-until-the-role-may-send-to-it"
GROUP = "negative-boundary"
SERVICES = ["lambda", "sqs"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c7")
def run(ctx) -> None:
    """A DeadLetterConfig the role cannot SendMessage to is refused at create; after the grant it sticks.

    Lambda checks the execution role against the target queue when DeadLetterConfig is set, refusing
    CreateFunction without sqs:SendMessage, and the same configuration succeeds once the role is granted.
    """
    dlq = _queue(ctx, "dlq", MessageRetentionPeriod=1209600)
    role, role_arn = _role(ctx)
    lam = ctx.client("lambda")
    name = _name(ctx, "handler")
    # Netted before the attempt: an emulator that accepts the refused configuration creates it.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=name),
                                  f"lambda function {name}"))
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        code, msg = _error(lambda: lam.create_function(
            FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
            Code={"ZipFile": _zip(_HANDLER_SRC)}, Timeout=300, MemorySize=512,
            DeadLetterConfig={"TargetArn": dlq["arn"]}, Tags=_TAGS))
        if "assumed" not in msg or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert code == "InvalidParameterValueException", f"got {code!r}: {msg}"
    assert msg == "The provided execution role does not have permissions to call SendMessage on SQS", msg
    code, msg = _error(lambda: lam.get_function(FunctionName=name))
    assert (code, msg) == ("ResourceNotFoundException",
                            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"), \
        f"a refused function exists ({code!r}: {msg!r})"

    _grant_send(ctx, role)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            fn = _function(ctx, role_arn, {"LOGLEVEL": "10"}, dlq_arn=dlq["arn"])
            break
        except ClientError as exc:
            if "SendMessage" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(4)
    cfg = lam.get_function_configuration(FunctionName=fn["fn"])
    assert cfg["DeadLetterConfig"] == {"TargetArn": dlq["arn"]}, f"reads {cfg.get('DeadLetterConfig')!r}"


#: Every physical name is minted from ctx.unique_name instead of pinned.
_PREFIX = "sim2real-onyx-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-onyx"}
_RUNTIME = "python3.12"
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
#: A fresh role and function converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 150
#: A late log flush can recreate a deleted group; it must stay gone this long.
_LOG_QUIET_S = 20
_LOG_REAP_DEADLINE_S = 240


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _role(ctx) -> tuple[str, str]:
    """A fresh execution role: basic execution only, no queue send permission yet."""
    iam = ctx.client("iam")
    name = _name(ctx, "role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    return name, arn


def _grant_send(ctx, role: str) -> None:
    """Grants the role sqs:SendMessage (plus the consumer actions) on queues under our prefix."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                   "sqs:ChangeMessageVisibility", "sqs:GetQueueUrl", "sqs:SendMessage"],
        "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{_PREFIX}*"}]}
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName="Queues",
                                      PolicyDocument=json.dumps(policy))


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, role_arn: str, env: dict, *, dlq_arn: str | None = None) -> dict:
    """A function on the execution role, 300 s / 512 MB, with the given DeadLetterConfig (if any).

    A role minted seconds ago is not yet assumable by Lambda; that one refusal is retried, bounded.
    The log-group reap is registered BEFORE the create, so LIFO runs it after the delete.
    """
    lam = ctx.client("lambda")
    fn = _name(ctx, "handler")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, group))
    kw = {"DeadLetterConfig": {"TargetArn": dlq_arn}} if dlq_arn else {}
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER_SRC)},
                Timeout=300, MemorySize=512, Environment={"Variables": env},
                Tags=_TAGS, **kw,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn),
                                  f"lambda function {fn}"))
    _wait_function(ctx, fn)
    return {"fn": fn, "arn": arn, "group": group}


def _wait_function(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return cfg
        assert time.monotonic() < deadline, (
            f"function {fn} did not settle: State={cfg.get('State')!r} "
            f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _reap_log_group(ctx, group: str) -> None:
    """Delete the group and require it to STAY gone for a quiet window.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group. So: re-delete on every
    reappearance until it has been absent for _LOG_QUIET_S, bounded by _LOG_REAP_DEADLINE_S.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_REAP_DEADLINE_S
    quiet_since = None
    while True:
        present = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                   if g["logGroupName"] == group]
        if present:
            quiet_since = None
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        elif quiet_since is None:
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since >= _LOG_QUIET_S:
            return
        assert time.monotonic() < deadline, f"log group {group} keeps reappearing"
        time.sleep(4)


def _queue(ctx, kind: str, **attrs) -> dict:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=_name(ctx, kind),
                           Attributes={k: str(v) for k, v in attrs.items()}, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("sqs").delete_queue(QueueUrl=url),
                                  f"sqs queue {url}"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _quiet(fn, what: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "AWS.SimpleQueueService.NonExistentQueue",
                                                   "QueueDoesNotExist", "ResourceNotFound"):
            raise RuntimeError(f"{what}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: The deployed handler's logic is irrelevant here: the check never invokes the function, only
#: creates it, so the code just has to be a valid, minimal index.handler.
_HANDLER_SRC = "def handler(event, context):\n    return {\"statusCode\": 200}\n"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
