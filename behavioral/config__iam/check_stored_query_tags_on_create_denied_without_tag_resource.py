"""stored-query-tags-on-create-denied-without-tag-resource."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stored-query-tags-on-create-denied-without-tag-resource"
GROUP = "authorization"
SERVICES = ["config", "iam"]

_BASE = ["config:PutStoredQuery", "config:GetStoredQuery", "config:ListStoredQueries",
         "config:ListTagsForResource"]
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(code, message) of a refused call; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {out!r}")


def _tolerating(undo, *gone_codes):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _backoff(fn, retry_codes, attempts=9):
    """Call ``fn`` until it stops raising one of ``retry_codes`` (IAM and STS propagation)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _drop_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _new_role(ctx, iam, prefix, principal):
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    return name, arn


_EXPRESSION = "SELECT resourceId, resourceType WHERE resourceType = 'AWS::SQS::Queue'"


def _allow(iam, role, actions):
    iam.put_role_policy(
        RoleName=role,
        PolicyName="stored-queries",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }),
    )


def _owned(ctx, cfg, name):
    """Delete the query ``name`` at the end, whether or not a save of it is accepted."""
    ctx.on_cleanup(_tolerating(lambda: cfg.delete_stored_query(QueryName=name),
                               "ResourceNotFoundException"))
    return name


def _save(client, name, tags=None):
    """PutStoredQuery as ``client``, returning the query's ARN."""
    extra = {"Tags": tags} if tags else {}
    return client.put_stored_query(
        StoredQuery={"QueryName": name, "Expression": _EXPRESSION}, **extra
    )["QueryArn"]


def _listed(cfg, name):
    names = []
    token = None
    while True:
        page = cfg.list_stored_queries(**({"NextToken": token} if token else {}))
        names += [q for q in page["StoredQueryMetadata"] if q["QueryName"] == name]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Saving a stored query with tags also needs config:TagResource, and a refused save creates no
    query; tags saved with a query are absent from GetStoredQuery and ListStoredQueries and are
    returned by ListTagsForResource.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/query-using-sql-editor-cli.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    labels = [{"Key": "team", "Value": "inventory"}, {"Key": "sim2real", "Value": CHECK}]

    saver, saver_arn = _new_role(
        ctx, iam, "sim2real-xsvc-sq-", {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    )
    _allow(iam, saver, _BASE)
    assumed = _backoff(
        lambda: sts.assume_role(RoleArn=saver_arn, RoleSessionName=ctx.unique_name("s-")),
        ("AccessDenied",),
    )
    caller = assumed["AssumedRoleUser"]["Arn"]
    creds = assumed["Credentials"]
    scoped = ctx.client("config", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    plain = _owned(ctx, cfg, ctx.unique_name("sim2real_xsvc_plain_"))
    _backoff(lambda: _save(scoped, plain),
             ("AccessDeniedException", "UnrecognizedClientException"))
    got = cfg.get_stored_query(QueryName=plain)["StoredQuery"]
    assert got["Expression"] == _EXPRESSION, f"the untagged query reads back {got!r}"

    tagged = _owned(ctx, cfg, ctx.unique_name("sim2real_xsvc_tagged_"))
    code, message = _refusal(lambda: _save(scoped, tagged, labels))
    expected = (
        f"User: {caller} is not authorized to perform: config:TagResource on resource: "
        f"arn:aws:config:{ctx.region}:{ctx.account}:stored-query/{tagged}/* because no "
        f"identity-based policy allows the config:TagResource action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"a tagged save without config:TagResource gave {(code, message)!r}, expected "
        f"{('AccessDeniedException', expected)!r}"
    )
    code, message = _refusal(lambda: cfg.get_stored_query(QueryName=tagged))
    missing = (
        "ResourceNotFoundException",
        f"The query '{tagged}' provided in the request is invalid. Please check the query name.",
    )
    assert (code, message) == missing, (
        f"the refused tagged save must leave no query; GetStoredQuery gave {(code, message)!r}, "
        f"expected {missing!r}"
    )

    _allow(iam, saver, _BASE + ["config:TagResource"])
    arn = _backoff(lambda: _save(scoped, tagged, labels), ("AccessDeniedException",))
    read = cfg.get_stored_query(QueryName=tagged)["StoredQuery"]
    assert "Tags" not in read and read["QueryArn"] == arn, (
        f"GetStoredQuery returned {sorted(read)!r} with ARN {read.get('QueryArn')!r}"
    )
    rows = _listed(cfg, tagged)
    assert len(rows) == 1 and "Tags" not in rows[0], f"ListStoredQueries returned {rows!r}"
    on_query = cfg.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert sorted((t["Key"], t["Value"]) for t in on_query) == sorted(
        (t["Key"], t["Value"]) for t in labels
    ), f"ListTagsForResource returned {on_query!r}, expected {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
