"""lambda-node-sigv4-json-put-and-consistent-get-reach-dynamodb-by-regional-host."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-node-sigv4-json-put-and-consistent-get-reach-dynamodb-by-regional-host"
GROUP = "in-function-sdk"
SERVICES = ["dynamodb", "lambda"]

_TAGS = {"sim2real": CHECK}

# A SigV4 signer on Node's crypto and https alone; the host is the service's AWS name for the
# function's region, the address an SDK's default endpoint resolution picks.
_SIGV4_JS = r"""
const crypto = require('crypto');
const https = require('https');
const hmac = (key, text) => crypto.createHmac('sha256', key).update(text).digest();
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');
function signedPost(service, headers, body, secret) {
  const region = process.env.AWS_REGION;
  const host = service + '.' + region + '.amazonaws.com';
  const stamp = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const day = stamp.slice(0, 8);
  const all = { ...headers, host, 'x-amz-date': stamp,
    'x-amz-security-token': process.env.AWS_SESSION_TOKEN };
  const names = Object.keys(all).sort();
  const canonical = ['POST', '/', '', ...names.map((n) => n + ':' + all[n]), '', names.join(';'),
    sha256(body)].join('\n');
  const scope = day + '/' + region + '/' + service + '/aws4_request';
  const toSign = ['AWS4-HMAC-SHA256', stamp, scope, sha256(canonical)].join('\n');
  let key = hmac('AWS4' + secret, day);
  for (const part of [region, service, 'aws4_request']) {
    key = hmac(key, part);
  }
  const signature = crypto.createHmac('sha256', key).update(toSign).digest('hex');
  all.authorization = 'AWS4-HMAC-SHA256 Credential=' + process.env.AWS_ACCESS_KEY_ID + '/' + scope
    + ', SignedHeaders=' + names.join(';') + ', Signature=' + signature;
  all['content-length'] = Buffer.byteLength(body);
  return new Promise((resolve, reject) => {
    const req = https.request({ hostname: host, path: '/', method: 'POST', headers: all }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, body: text }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
"""

_HANDLER = _SIGV4_JS + r"""
const call = async (target, payload) => {
  const res = await signedPost('dynamodb', {
    'content-type': 'application/x-amz-json-1.0',
    'x-amz-target': 'DynamoDB_20120810.' + target,
  }, JSON.stringify(payload), process.env.AWS_SECRET_ACCESS_KEY);
  return { status: res.status, body: JSON.parse(res.body) };
};
exports.handler = async (event) => {
  const put = await call('PutItem', {
    TableName: event.table,
    Item: { pk: { S: event.pk }, note: { S: event.note }, n: { N: '42' } },
  });
  if (put.status === 400 && (put.body.__type || '').endsWith('AccessDeniedException')) {
    return { propagating: true, put };
  }
  const got = await call('GetItem', { TableName: event.table, Key: { pk: { S: event.pk } },
    ConsistentRead: true });
  return { put, got };
};
"""


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Node.js function's own SigV4-signed JSON PutItem and consistent GetItem to
    dynamodb.<region>.amazonaws.com store and return the item, which the runner reads too.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.LowLevelAPI.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    table = ctx.unique_name("sim2real-sigddb-")
    arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": int(_budget_s(ctx, 120.0) / 2)})
    _, role_arn = _role(ctx, iam, "sim2real-sigddb-role-", [
        {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"], "Resource": arn}])
    fn = _function(ctx, lam, "sim2real-sigddb-fn-", role_arn, "nodejs22.x", "index.handler",
                   _zip({"index.js": _HANDLER}))

    pk = ctx.unique_name("item-")
    note = ctx.unique_name("note-")
    got = _invoke(ctx, lam, fn, {"table": table, "pk": pk, "note": note})
    assert got["put"] == {"status": 200, "body": {}}, f"PutItem answered {got['put']!r}"
    item = {"pk": {"S": pk}, "note": {"S": note}, "n": {"N": "42"}}
    assert got["got"] == {"status": 200, "body": {"Item": item}}, (
        f"GetItem inside the function answered {got['got']!r}, expected {item!r}"
    )
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")
    assert stored == item, f"the runner read {stored!r}, expected the function's item {item!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of *not_found*."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _role(ctx, iam, prefix: str, statements: list[dict]) -> tuple[str, str]:
    """A Lambda execution role holding only *statements*; no log writes, so no log group is left."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
    return buf.getvalue()


def _function(ctx, lam, prefix: str, role_arn: str, runtime: str, handler: str, code: bytes,
              **extra) -> str:
    """Create a function, retrying while its new role propagates, and wait until it is Active."""
    name = ctx.unique_name(prefix)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512, Tags=_TAGS, **extra,
            )
            break
        except ClientError as exc:
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                           and "assumed" in str(exc))
            if not propagating or time.monotonic() > deadline:
                if propagating and _budget_spent(ctx):
                    raise TimeoutError("run budget ended while the role propagated") from exc
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    timeout = _budget_s(ctx, 150.0)
    deadline = time.monotonic() + timeout
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return name
        assert conf["State"] == "Pending", f"function {name} became {conf['State']!r}: {conf!r}"
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name} was Pending")
            raise AssertionError(f"function {name} still Pending after {timeout:.0f}s")
        time.sleep(2.0)


def _invoke(ctx, lam, name: str, event: dict) -> dict:
    """Invoke and decode; a handler error fails the check with the runtime's error payload.

    Retries while a just-granted permission is still denied inside the function.
    """
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        response = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
        payload = json.loads(response["Payload"].read() or b"null")
        assert "FunctionError" not in response, (
            f"{name} raised {response['FunctionError']!r}: {payload!r}"
        )
        if not (isinstance(payload, dict) and payload.get("propagating")):
            return payload
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name}'s role was denied")
            raise AssertionError(f"{name}'s role was still denied: {payload!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
