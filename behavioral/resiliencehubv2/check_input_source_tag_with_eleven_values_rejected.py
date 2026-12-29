"""input-source-tag-with-eleven-values-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-source-tag-with-eleven-values-rejected"
GROUP = "input-sources"
SERVICES = ["resiliencehubv2"]

_ASSUMABLE_BY_RESILIENCEHUB = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "resiliencehub.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call, undo):
    """(code, message) of the refusal ``call()`` raises; a success registers ``undo(answer)``
    as a cleanup of what it created, then fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    undo(answer)
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _service_arn(ctx, rh, iam) -> str:
    """A service of this check with its own invoker role; both are deleted in cleanup."""
    role = ctx.unique_name("sim2real-behav-rhv2-tagv-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_RESILIENCEHUB,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    not_yet = (f"Cannot assume invoker role '{role}'. Ensure the role exists and its trust policy "
               "allows access.")
    name = ctx.unique_name("sim2real-behav-rhv2-tagv-")
    for attempt in range(10):
        try:
            arn = rh.create_service(name=name, regions=[ctx.region],
                                    permissionModel={"invokerRoleName": role},
                                    tags={"sim2real": CHECK})["service"]["serviceArn"]
            break
        except ClientError as exc:
            # A new role is refused with this message until IAM has propagated it.
            if exc.response["Error"].get("Message") != not_yet or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda a=arn: rh.delete_service(serviceArn=a), "ResourceNotFoundException"))
    form = (rf"arn:aws(-[a-z]+)*:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:"
            rf"service/{re.escape(name)}:[a-z0-9]{{6}}")
    assert re.fullmatch(form, arn), (
        "the service ARN must be service/<name sent>:<six-character id> in this Region and account"
    )
    return arn


def _sources(rh, arn: str) -> dict:
    """Every input source of the service, by id, paged to the end."""
    found, token = {}, None
    while True:
        page = rh.list_input_sources(serviceArn=arn, **({"nextToken": token} if token else {}))
        for summary in page["inputSourceSummaries"]:
            found[summary["inputSourceId"]] = summary
        token = page.get("nextToken")
        if not token:
            return found


def _until(ctx, read, want, what: str):
    """Poll ``read()`` until it equals ``want``; raise naming the last answer when time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left - 10.0)))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource tag of an input source holds at most 10 values: 10 and none are stored as sent,
    11 is refused with ValidationException and creates no input source.
    """
    rh = ctx.client("resiliencehubv2")
    arn = _service_arn(ctx, rh, ctx.client("iam"))
    def _drop_source(r):
        """Delete what a request that was expected to be refused created anyway."""
        ctx.on_cleanup(_teardown(
            lambda s=r["inputSourceId"]: rh.delete_input_source(serviceArn=arn, inputSourceId=s),
            "ResourceNotFoundException"))


    ten = [f"tier{i:02d}" for i in range(10)]
    accepted = [{"key": "team", "values": ten}, {"key": "owner", "values": []}]
    kept = rh.create_input_source(serviceArn=arn, resourceConfiguration={"resourceTags": accepted})
    kept_id = kept["inputSourceId"]
    ctx.on_cleanup(_teardown(lambda s=kept_id: rh.delete_input_source(serviceArn=arn, inputSourceId=s),
                             "ResourceNotFoundException"))
    assert isinstance(kept_id, str) and re.fullmatch(r"\S{1,255}", kept_id), (
        "an input source id must be 1 to 255 non-space characters"
    )

    # The refused request is the accepted one with an 11th value on the same tag, nothing else.
    eleven = [{"key": "team", "values": ten + ["tier10"]}, {"key": "owner", "values": []}]
    code, message = _refusal(
        lambda: rh.create_input_source(serviceArn=arn, resourceConfiguration={"resourceTags": eleven}), _drop_source
    )
    # The tag member fails its schema on the value count alone, so no union member matches.
    expected = "[instance failed to match exactly one schema (matched 0 out of 7)]"
    assert (code, message) == ("ValidationException", expected), (
        f"11 values in one tag answered {code!r}: {message!r}"
    )

    listed = {}

    def ids():
        listed.clear()
        listed.update(_sources(rh, arn))
        return set(listed)

    _until(ctx, ids, {kept_id}, "the service must hold only the accepted input source")
    stored = listed[kept_id]
    assert stored["type"] == "TAGS", f"a tag input source lists type {stored['type']!r}"
    # The order of tags and values in a listing is not documented, so each is compared as a set.
    by_key = {t["key"]: sorted(t["values"]) for t in stored["resourceTags"]}
    sent = {t["key"]: sorted(t["values"]) for t in accepted}
    assert by_key == sent and len(stored["resourceTags"]) == len(accepted), (
        f"the accepted tags must be stored as sent: {sent!r}, listed {stored['resourceTags']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
