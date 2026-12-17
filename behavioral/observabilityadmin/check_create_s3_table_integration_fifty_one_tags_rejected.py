"""create-s3-table-integration-fifty-one-tags-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-s3-table-integration-fifty-one-tags-rejected"
GROUP = "tagging"
SERVICES = ["observabilityadmin"]

_ARN = r"arn:aws[a-z0-9-]*:observabilityadmin:{region}:{account}:s3tableintegration/[A-Za-z0-9_-]+"
_NOT_FOUND = "ResourceNotFoundException"
_HEAD = "1 validation error detected: Value '"
_TAIL = "' at 'tags' failed to satisfy constraint: Member must have length less than or equal to 50"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait(read, done, what: str, ctx, floor_s: float = 20.0):
    """Poll ``read()`` until ``done(value)``, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 30.0) if left is not None else 240.0)
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _status_or_gone(obs, arn: str) -> str:
    try:
        return obs.get_s3_table_integration(Arn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return "GONE"
        raise


def _delete_until_gone(obs, arn: str, ctx) -> None:
    """Delete the integration and wait until a read no longer finds it."""
    try:
        obs.delete_s3_table_integration(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
    _wait(lambda: _status_or_gone(obs, arn), lambda s: s == "GONE",
          "deleted S3 table integration", ctx)


def _create_role(ctx, iam) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-s3tint-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    write = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:integrateWithS3Table"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*",
            "Condition": {"StringEquals": {"aws:ResourceAccount": ctx.account}},
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="table-write", PolicyDocument=json.dumps(write))
    return name, arn


def _drop_role(iam, name: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="table-write"),
                 lambda: iam.delete_role(RoleName=name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _first_create(obs, role_arn: str) -> str:
    """Create with no tags, retrying only while the new role is not yet usable (IAM propagation)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return obs.create_s3_table_integration(
                RoleArn=role_arn, Encryption={"SseAlgorithm": "AES256"})["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:logs-s3-table-integration")
def run(ctx) -> None:
    """ListTagsForResource on an S3 table integration returns exactly its creation tags: an empty
    map when none were given, all 50 at the limit; 51 tags are refused and create nothing.
    """
    obs = ctx.client("observabilityadmin")
    iam = ctx.client("iam")
    arn_shape = re.compile(_ARN.format(region=re.escape(ctx.region), account=ctx.account) + r"\Z")
    _, role_arn = _create_role(ctx, iam)

    # An S3 table integration is one per account and Region; a prior one makes this create 409.
    bare = _first_create(obs, role_arn)
    ctx.on_cleanup(lambda a=bare: _delete_until_gone(obs, a, ctx))
    assert arn_shape.match(bare), f"integration ARN {bare!r} is not an s3tableintegration ARN"
    _wait(lambda: _status_or_gone(obs, bare), lambda s: s == "ACTIVE", "new integration", ctx)
    bare_tags = obs.list_tags_for_resource(ResourceARN=bare)["Tags"]
    assert bare_tags == {}, f"an integration created without tags lists tags {bare_tags!r}"
    _delete_until_gone(obs, bare, ctx)

    too_many = {f"label-{i:02d}": f"value-{i:02d}" for i in range(1, 51)}
    too_many["sim2real"] = CHECK
    assert len(too_many) == 51
    code, message = _refusal(lambda: obs.create_s3_table_integration(
        RoleArn=role_arn, Encryption={"SseAlgorithm": "AES256"}, Tags=too_many))
    # The message echoes the tag map in no documented order: parse the echo, then match it whole.
    echo = re.fullmatch(re.escape(_HEAD) + r"\{(.*)\}" + re.escape(_TAIL), message)
    assert echo, f"51 creation tags answered {(code, message)!r}"
    echoed = dict(pair.split("=", 1) for pair in echo.group(1).split(", "))
    assert echoed == too_many, f"the refusal echoed {len(echoed)} tags that differ from those sent"
    expected = _HEAD + "{" + echo.group(1) + "}" + _TAIL
    assert (code, message) == ("ValidationException", expected), (
        f"51 creation tags answered {(code, message)!r}"
    )

    at_limit = {f"label-{i:02d}": f"value-{i:02d}" for i in range(1, 50)}
    at_limit["sim2real"] = CHECK
    assert len(at_limit) == 50
    # Succeeding at all proves the refused create left no integration behind (one per account).
    tagged = obs.create_s3_table_integration(
        RoleArn=role_arn, Encryption={"SseAlgorithm": "AES256"}, Tags=at_limit)["Arn"]
    ctx.on_cleanup(lambda a=tagged: _delete_until_gone(obs, a, ctx))
    assert arn_shape.match(tagged), f"integration ARN {tagged!r} is not an s3tableintegration ARN"
    assert tagged != bare, "a new integration reused the deleted integration's ARN"
    _wait(lambda: _status_or_gone(obs, tagged), lambda s: s == "ACTIVE", "tagged integration", ctx)
    listed = obs.list_tags_for_resource(ResourceARN=tagged)["Tags"]
    assert listed == at_limit, (
        f"ListTagsForResource returned {len(listed)} tags; missing "
        f"{sorted(set(at_limit.items()) - set(listed.items()))!r}, extra "
        f"{sorted(set(listed.items()) - set(at_limit.items()))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
