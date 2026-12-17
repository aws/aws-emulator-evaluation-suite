"""list-functions-all-versions-lists-each-published-version."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-functions-all-versions-lists-each-published-version"
GROUP = "listing"
SERVICES = ["lambda"]

_CODE = "def handler(event, context):\n    return 'v'\n"
_ROLE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_MAX_PAGES = 500  # a marker chain that never ends fails instead of looping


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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _CODE)
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the fresh role cannot be assumed yet."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": _archive()}, Description="rev-0", Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # role propagation
    raise AssertionError("unreachable")


def _idle(lam, name: str, budget_s: float = 120.0) -> None:
    """Poll until the function is Active and no update is running."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"function stayed busy: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(1)


def _entries(lam, fn_arn: str, **kwargs) -> dict:
    """Every ListFunctions entry whose ARN is ``fn_arn`` or one of its qualifiers, keyed by Version."""
    found: dict = {}
    marker = None
    for _ in range(_MAX_PAGES):
        page = lam.list_functions(**kwargs, **({"Marker": marker} if marker else {}))
        for item in page["Functions"]:
            if item["FunctionArn"] == fn_arn or item["FunctionArn"].startswith(f"{fn_arn}:"):
                assert item["Version"] not in found, (
                    f"version {item['Version']!r} of the function was listed twice"
                )
                found[item["Version"]] = item
        marker = page.get("NextMarker")
        if not marker:
            return found
    raise AssertionError(f"ListFunctions still returned a NextMarker after {_MAX_PAGES} pages")


def _listed(lam, fn_arn: str, want: set, budget_s: float = 60.0, **kwargs) -> dict:
    """Poll the full listing until the function's entries are exactly ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _entries(lam, fn_arn, **kwargs)
        if set(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"ListFunctions {kwargs!r} listed versions {sorted(got)!r}, "
                                 f"expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFunctions lists only $LATEST of a function by default; FunctionVersion=ALL adds one
    entry per published version, each its own FunctionName, qualified ARN and configuration.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lf-all-")
    role = ctx.unique_name("sim2real-lf-all-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ROLE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn_arn = _new_function(lam, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _idle(lam, name)

    revs = (("rev-1", 4), ("rev-2", 7))
    published = []
    for rev, timeout in revs:
        lam.update_function_configuration(FunctionName=name, Description=rev, Timeout=timeout)
        _idle(lam, name)
        version = lam.publish_version(FunctionName=name)["Version"]
        assert re.fullmatch(r"[1-9][0-9]*", version), f"PublishVersion returned Version {version!r}"
        published.append(version)
    assert int(published[1]) > int(published[0]), f"two publishes after changes returned {published!r}"

    default_view = _listed(lam, fn_arn, {"$LATEST"})
    assert default_view["$LATEST"]["FunctionArn"] == fn_arn, (
        f"the default listing gave ARN {default_view['$LATEST']['FunctionArn']!r} for $LATEST, "
        f"expected the unqualified function ARN"
    )

    every = _listed(lam, fn_arn, {"$LATEST", *published}, FunctionVersion="ALL")
    for version, item in every.items():
        assert item["FunctionName"] == name, (
            f"version {version!r} was listed with FunctionName {item['FunctionName']!r}, expected {name!r}"
        )
    for version, (rev, timeout) in zip(published, revs):
        item = every[version]
        assert item["FunctionArn"] == f"{fn_arn}:{version}", (
            f"version {version!r} was listed with ARN {item['FunctionArn']!r}, "
            f"expected the function ARN qualified with ':{version}'"
        )
        assert item["Description"] == rev, (
            f"version {version!r} was listed with Description {item['Description']!r}, expected {rev!r}"
        )
        assert item["Timeout"] == timeout, (
            f"version {version!r} was listed with Timeout {item['Timeout']!r}, expected {timeout}"
        )
        direct = lam.get_function_configuration(FunctionName=name, Qualifier=version)
        assert (direct["Description"], direct["Timeout"]) == (rev, timeout), (
            f"GetFunctionConfiguration of version {version!r} read "
            f"{(direct['Description'], direct['Timeout'])!r}, expected {(rev, timeout)!r}"
        )
    latest = (every["$LATEST"]["Description"], every["$LATEST"]["Timeout"])
    assert latest == ("rev-2", 7), f"$LATEST was listed with (Description, Timeout) {latest!r}"

    lam.delete_function(FunctionName=name, Qualifier=published[0])
    _listed(lam, fn_arn, {"$LATEST", published[1]}, FunctionVersion="ALL")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
