"""Application identity is resolved locally and remains bound to signed checks."""

import base64
import hashlib
import json
import unittest
from datetime import UTC, datetime, timedelta

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_observe import DEPLOYMENT, ORG, VERSION, operation

from authrail import AsyncEnforceClient, AsyncObserveClient, AuthRailError


def identity():
    return dict(
        formatVersion=1,
        organisationId=ORG,
        deploymentId=DEPLOYMENT,
        bundleId=VERSION,
        sequence=2,
        mode="enforce",
        expiresAt=(datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
    )


def config(transport):
    return dict(
        sidecar_url="http://127.0.0.1:7078",
        adapter_token="a" * 32,
        executor_private_key=Ed25519PrivateKey.from_private_bytes(bytes(32)),
        transport=httpx.MockTransport(transport),
    )


class SidecarConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def test_connect_uses_authenticated_identity_for_subsequent_requests(self):
        requests = []

        def handle(request):
            requests.append(request)
            self.assertEqual(request.headers["Authorization"], "Bearer " + "a" * 32)
            if request.url.path == "/integration-operations":
                return httpx.Response(200, json=identity())
            if request.url.path == "/contextual-requirements":
                return httpx.Response(404)
            body = json.loads(request.content)
            proof = body["identityProof"]
            statement = dict(
                type="authrail.observe.executor.v1", organisationId=ORG,
                deploymentId=DEPLOYMENT, requestId=body["requestId"],
                actionKey="invoice-123", operationVersionId=VERSION, phase="tool_call",
                inputSha256=hashlib.sha256(b'{"arguments":{"amount":1}}').hexdigest(),
                attribution={key: body["attribution"][key] for key in (
                    "principalId", "sessionId", "resourceId", "principalSource", "resourceSource"
                )}, issuedAt=proof["issuedAt"],
                expiresAt=proof["expiresAt"],
            )
            signature = proof["signature"]
            Ed25519PrivateKey.from_private_bytes(bytes(32)).public_key().verify(
                base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
                json.dumps(statement, separators=(",", ":")).encode(),
            )
            return httpx.Response(
                200,
                json=dict(
                    requestId=body["requestId"],
                    mode="observe",
                    enforced=False,
                    coverage="uncovered",
                    outcome="additional_context_required",
                ),
            )

        async with await AsyncObserveClient.connect(**config(handle)) as client:
            self.assertEqual(client._organisation_id, ORG)
            self.assertEqual(client._deployment_id, DEPLOYMENT)
            await client.evaluate(client.prepare(operation(), {"amount": 1}), "tool_call")
        self.assertEqual(requests[0].url.path, "/integration-operations")
        self.assertEqual(requests[-1].url.path, "/evaluate")
        async with await AsyncEnforceClient.connect(**config(handle)) as enforce:
            self.assertEqual(enforce._organisation_id, ORG)
            self.assertEqual(enforce._deployment_id, DEPLOYMENT)

    async def test_sidecar_connection_failure_boundary(self):
        with self.subTest(case="connect_rejects_unavailable_expired_or_malformed_identity"):
            await self._check_connect_rejects_unavailable_expired_or_malformed_identity()
        with self.subTest(case="connect_does_not_send_credentials_to_an_external_address"):
            await self._check_connect_does_not_send_credentials_to_an_external_address()
        with self.subTest(case="failed_connection_closes_its_http_transport"):
            await self._check_failed_connection_closes_its_http_transport()

    async def _check_connect_rejects_unavailable_expired_or_malformed_identity(self):
        responses = [
            httpx.Response(302, headers={"Location": "https://example.com"}),
            httpx.Response(200, json=identity() | {"organisationId": "wrong"}),
            httpx.Response(200, json=identity() | {"expiresAt": "2000-01-01T00:00:00Z"}),
            httpx.Response(200, content=json.dumps(identity()) + "{}"),
            httpx.Response(200, content="x" * (512 * 1024 + 1)),
        ]
        for response in responses:
            with self.subTest(status=response.status_code), self.assertRaises(AuthRailError):
                await AsyncObserveClient.connect(**config(lambda request, r=response: r))

    async def _check_connect_does_not_send_credentials_to_an_external_address(self):
        requests = []
        values = config(lambda request: requests.append(request))
        values["sidecar_url"] = "https://example.com"
        with self.assertRaises(AuthRailError):
            await AsyncObserveClient.connect(**values)
        self.assertEqual(requests, [])

    async def _check_failed_connection_closes_its_http_transport(self):
        class RejectedConnection(httpx.AsyncBaseTransport):
            closed = False

            async def handle_async_request(self, request):
                return httpx.Response(503)

            async def aclose(self):
                self.closed = True

        transport = RejectedConnection()
        values = config(lambda request: httpx.Response(200, json=identity()))
        values["transport"] = transport
        with self.assertRaises(AuthRailError):
            await AsyncObserveClient.connect(**values)
        self.assertTrue(transport.closed)
