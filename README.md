<p align="center"><img src="https://raw.githubusercontent.com/AuthRail/authrail-sdk-python/v0.2.1/assets/authrail-logo.png" alt="AuthRail" width="96" /></p>

# AuthRail Python

AuthRail helps organisations understand, govern and control what their AI systems do.
Gain visibility into AI operations, define rules using organisational policies,
control which actions AI systems can take, and require human approval for sensitive
decisions.

The Python SDK checks async functions in your application against the deployment’s published rules (Rails). Its client sends requests to a **sidecar**, a process running beside the application. The [connected client example](verification/connected_client.py) uses `AsyncEnforceClient` to submit a protected request, then opens a fresh client to resume after approval.

Start in **Observe** to see how the rules apply while the function continues
running. Switch to **Enforce** when the function should wait for permission;
the SDK also checks its result before returning it to the agent. A decision
explains permission, while a completion report describes what the application
says it did. When an operation affects an external provider, check that provider’s
record to establish its effect independently.

[Documentation](https://docs.authrail.io) ·
[Sidecar](https://github.com/AuthRail/authrail-sidecar) ·
[Node.js SDK](https://github.com/AuthRail/authrail-sdk-node) ·
[Go SDK](https://github.com/AuthRail/authrail-sdk-go) ·
[Python SDK](https://github.com/AuthRail/authrail-sdk-python)

## Install

Install the package in your application’s virtual environment using Python 3.11 or newer. Use the async client in the process that runs the protected function.

```sh
python -m pip install authrail==0.2.1
```

Choose the Sidecar release from the [SDK compatibility guide](https://docs.authrail.io/docs/compatibility).

For a local rule check, the SDK sends the function arguments and result to the sidecar over loopback. AuthRail receives a decision record with identifiers and digests. When the application reports an outcome, the sidecar forwards its signed receipt, which can include a provider reference. Review summaries can also disclose fields the application supplies. Enabling Contextual AI or invoking a hosted model sends content for that separate request.

## Protect your first function

1. Register the Action and its inputs and result in AuthRail. Select its Rails for your application deployment.
2. Start the sidecar beside your application and connect the SDK. With sidecar 0.3.0, Docker users can pull `authrail/authrail-sidecar:0.3.0` from Docker Hub. The [Compose guide](https://github.com/AuthRail/authrail-sidecar/blob/main/docker/README.md) covers credentials, storage and readiness.
3. [Observe a call](INTEGRATION.md#observe-a-function) to see the decision. [Use Enforce](INTEGRATION.md#require-permission-with-enforce) when the function should run only after permission is granted.

[Approval and recovery example](verification/connected_client.py) · [Integration guide for this SDK](INTEGRATION.md) · [SDK and sidecar versions](https://docs.authrail.io/docs/compatibility)

## Unified Rails compatibility

SDK 0.2.1 carries unified check identities for Guard processing and Contextual AI. Use Sidecar 0.4.2 for unified Rails. SDK 0.2.0 and Sidecar 0.4.1 remain a supported pairing for existing Rails.

## Local Git checks

Install Lefthook 2.2.4 and run `lefthook install` from this repository.
Activate your development virtual environment with the `dev` dependencies before committing or pushing.
