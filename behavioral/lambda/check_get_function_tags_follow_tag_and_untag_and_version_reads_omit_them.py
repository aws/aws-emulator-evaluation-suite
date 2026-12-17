"""get-function-tags-follow-tag-and-untag-and-version-reads-omit-them."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-function-tags-follow-tag-and-untag-and-version-reads-omit-them"
GROUP = "tagging"
SERVICES = ["lambda"]

_CODE = "def handler(event, context):\n    return 'ok'\n"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", _CODE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_function(ctx, lam, name: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-fntags-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK, "stage": "blue"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while lam.get_function_configuration(FunctionName=name)["State"] != "Active":
        assert time.monotonic() < deadline, "function did not reach Active within 180 s"
        time.sleep(2)
    return arn


def _tags_until(read, want: dict, what: str) -> dict:
    """Poll ``read()`` until it returns ``want``; tag writes may surface after a short delay."""
    deadline = time.monotonic() + 30
    while True:
        got = read()
        if got == want:
            return got
        assert time.monotonic() < deadline, f"{what}: tags {got!r}, expected {want!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFunction's Tags are the function's live tag set: they follow TagResource and
    UntagResource and agree with ListTags, while a read qualified by a version carries no Tags.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-fntags-")
    arn = _new_function(ctx, lam, name)

    created = {"sim2real": CHECK, "stage": "blue"}
    got = lam.get_function(FunctionName=name)
    assert got.get("Tags") == created, f"GetFunction after create returned Tags {got.get('Tags')!r}"

    version = lam.publish_version(FunctionName=name)["Version"]
    assert version == "1", f"first published version was {version!r}"

    lam.tag_resource(Resource=arn, Tags={"stage": "green", "owner": "payments"})
    lam.untag_resource(Resource=arn, TagKeys=["sim2real"])
    expected = {"stage": "green", "owner": "payments"}

    _tags_until(lambda: lam.get_function(FunctionName=name).get("Tags"), expected,
                "unqualified GetFunction")
    _tags_until(lambda: lam.list_tags(Resource=arn)["Tags"], expected, "ListTags")
    versioned = lam.get_function(FunctionName=name, Qualifier=version)
    assert versioned["Configuration"]["Version"] == version, (
        f"the qualified read returned version {versioned['Configuration']['Version']!r}"
    )
    assert "Tags" not in versioned, f"a version read carried Tags {versioned.get('Tags')!r}"

    cfg = lam.get_function_configuration(FunctionName=name)
    assert "Tags" not in cfg, f"GetFunctionConfiguration carried tags: {cfg.get('Tags')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
