"""list-authorizers-item-agrees-with-describe-authorizer."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-authorizers-item-agrees-with-describe-authorizer"
GROUP = "relation"
SERVICES = ["iot"]

_HANDLER = (
    "def handler(event, context):\n"
    "    return {'isAuthenticated': False, 'principalId': 'none',\n"
    "            'disconnectAfterInSeconds': 300, 'refreshAfterInSeconds': 300,\n"
    "            'policyDocuments': []}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, iam, lam) -> str:
    """A denying authorizer function with its own execution role; returns its ARN."""
    fn = ctx.unique_name("sim2real-authrel-fn-")
    role = ctx.unique_name("sim2real-authrel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    logs = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [group, f"{group}:*"]}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps(logs))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))

    delay = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=3, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _retire(iot, name: str) -> None:
    """An ACTIVE authorizer is set INACTIVE before it can be deleted."""
    iot.update_authorizer(authorizerName=name, status="INACTIVE")
    iot.delete_authorizer(authorizerName=name)


def _listed(iot, status: str | None = None) -> dict[str, dict]:
    """Every ListAuthorizers item, keyed by name, across all pages."""
    found: dict[str, dict] = {}
    marker = None
    for _ in range(100):
        req = {"pageSize": 100}
        if status:
            req["status"] = status
        if marker:
            req["marker"] = marker
        page = iot.list_authorizers(**req)
        for item in page["authorizers"]:
            found[item["authorizerName"]] = item
        marker = page.get("nextMarker")
        if not marker:
            return found
    raise AssertionError("ListAuthorizers kept returning a nextMarker after 100 pages")


def _listed_when(iot, status, present: list[str], absent: list[str]) -> dict[str, dict]:
    """ListAuthorizers once it shows every name in ``present`` and none in ``absent``."""
    deadline = time.monotonic() + 60
    while True:
        found = _listed(iot, status)
        if all(n in found for n in present) and not any(n in found for n in absent):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListAuthorizers(status={status!r}) never showed {present!r} without {absent!r}; "
                f"of those it listed {sorted(n for n in present + absent if n in found)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListAuthorizers item, unfiltered or filtered by status, carries the authorizerName and
    authorizerArn DescribeAuthorizer returns; a deleted authorizer leaves both views.
    """
    iot = ctx.client("iot")
    lam = ctx.client("lambda")
    fn_arn = _function(ctx, ctx.client("iam"), lam)
    stem = ctx.unique_name("sim2real-authrel-")
    active, idle = f"{stem}-on", f"{stem}-off"

    for name, status in ((active, "ACTIVE"), (idle, "INACTIVE")):
        made = iot.create_authorizer(
            authorizerName=name, authorizerFunctionArn=fn_arn, signingDisabled=True,
            status=status, tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: _retire(iot, n), "ResourceNotFoundException"))
        lam.add_permission(
            FunctionName=fn_arn, StatementId=name[-60:].replace("-", "_"),
            Action="lambda:InvokeFunction", Principal="iot.amazonaws.com",
            SourceArn=made["authorizerArn"], SourceAccount=ctx.account,
        )

    described = {n: iot.describe_authorizer(authorizerName=n)["authorizerDescription"]
                 for n in (active, idle)}
    everything = _listed_when(iot, None, [active, idle], [])
    for name, d in described.items():
        item = everything[name]
        assert (item["authorizerName"], item["authorizerArn"]) == (d["authorizerName"], d["authorizerArn"]), (
            f"{name!r}: list {item!r} disagrees with describe "
            f"{ {'authorizerName': d['authorizerName'], 'authorizerArn': d['authorizerArn']}!r}"
        )
        want = f"arn:aws:iot:{ctx.region}:{ctx.account}:authorizer/{name}"
        assert d["authorizerArn"] == want, f"{name!r} has authorizerArn of the wrong form: {d['authorizerArn']!r}"

    on = _listed_when(iot, "ACTIVE", [active], [idle])
    assert on[active]["authorizerArn"] == described[active]["authorizerArn"], (
        f"the ACTIVE listing's ARN {on[active]['authorizerArn']!r} disagrees with describe"
    )
    off = _listed_when(iot, "INACTIVE", [idle], [active])
    assert off[idle]["authorizerArn"] == described[idle]["authorizerArn"], (
        f"the INACTIVE listing's ARN {off[idle]['authorizerArn']!r} disagrees with describe"
    )

    iot.delete_authorizer(authorizerName=idle)
    code, message = _refusal(lambda: iot.describe_authorizer(authorizerName=idle))
    assert code == "ResourceNotFoundException", (
        f"DescribeAuthorizer on the deleted authorizer gave {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith("Authorizer ") and message.endswith(" not found") and idle in message, (
        f"the not-found message {message!r} is not 'Authorizer <name> not found' naming the deleted authorizer"
    )
    remaining = _listed_when(iot, None, [active], [idle])
    assert remaining[active]["authorizerArn"] == described[active]["authorizerArn"], (
        f"the surviving authorizer's list item changed to {remaining[active]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
