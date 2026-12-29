"""create-test-with-twenty-one-parameters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-test-with-twenty-one-parameters-rejected"
GROUP = "tests"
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
    role = ctx.unique_name("sim2real-behav-rhv2-tprm-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUMABLE_BY_RESILIENCEHUB,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    not_yet = (f"Cannot assume invoker role '{role}'. Ensure the role exists and its trust policy "
               "allows access.")
    name = ctx.unique_name("sim2real-behav-rhv2-tprm-")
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


def _tests(rh, arn: str) -> dict:
    """Every test of the service, by id, paged to the end."""
    found, token = {}, None
    while True:
        page = rh.list_tests(serviceArn=arn, **({"nextToken": token} if token else {}))
        for summary in page["tests"]:
            found[summary["testId"]] = summary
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
    """CreateTest takes at most 20 parameters: 21 is refused for its size, 20 passes the size
    bound to the template's parameter check, and a valid map creates the only test.
    """
    rh = ctx.client("resiliencehubv2")
    arn = _service_arn(ctx, rh, ctx.client("iam"))
    def _drop_test(r):
        """Delete what a request that was expected to be refused created anyway."""
        ctx.on_cleanup(_teardown(lambda t=r["test"]["testId"]: rh.delete_test(serviceArn=arn, testId=t),
                                 "ResourceNotFoundException"))

    template = f"arn:aws:resiliencehub:{ctx.region}:aws:test-template/aws-dependency-validation:rtdep001"

    def params(n: int) -> dict:
        p = {"region": [ctx.region], "duration": ["15"]}
        for i in range(n - 2):
            p[f"extra{i:02d}"] = ["1"]
        return p

    code, message = _refusal(
        lambda: rh.create_test(serviceArn=arn, testTemplateArn=template, parameters=params(21)), _drop_test
    )
    assert (code, message) == (
        "ValidationException", "[object has too many properties (found 21 but schema requires at most 20)]"
    ), f"21 parameters answered {code!r}: {message!r}"

    # Twenty entries are within the bound, so the template's own parameter check answers instead.
    code, message = _refusal(
        lambda: rh.create_test(serviceArn=arn, testTemplateArn=template, parameters=params(20)), _drop_test
    )
    assert (code, message) == (
        "ValidationException",
        "Unknown parameter provided. Valid parameters for this template: dependencies, duration, region.",
    ), f"20 parameters must pass the size bound; answered {code!r}: {message!r}"
    assert _tests(rh, arn) == {}, "a refused CreateTest must leave the service without tests"

    good = params(2)
    tid = rh.create_test(serviceArn=arn, testTemplateArn=template, parameters=good)["test"]["testId"]
    ctx.on_cleanup(_teardown(lambda t=tid: rh.delete_test(serviceArn=arn, testId=t),
                             "ResourceNotFoundException"))
    uuid_form = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert isinstance(tid, str) and re.fullmatch(uuid_form, tid), "a test id must be a lowercase UUID"
    stored = rh.get_test(serviceArn=arn, testId=tid)["test"]["parameters"]
    assert stored == good, f"the accepted parameters must be stored as sent: {good!r}, read {stored!r}"
    _until(ctx, lambda: set(_tests(rh, arn)), {tid}, "the service must hold only the accepted test")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
