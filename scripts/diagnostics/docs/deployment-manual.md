# register-id deployment manual

The full [deployment manual for the pinned register-id revision](https://github.com/mosip-asia/dpi-register-id/blob/5e0b3df5df1fc5d79a9b277b6a361b0a68d15074/docs/deployment-manual.md) describes the chart fields, Keycloak clients and post-deployment checks.

On each fresh deployment, a Keycloak administrator must install the face-login plugin, configure realm `register-id`'s browser flow and set its Redeem secret to the value of `FACE_LOGIN_REDEEM_SECRET` in the `register-id` Kubernetes Secret. Run the Application update workflow's `face-login` operation once after the deploy, and again after any Keycloak restart: it installs the plug-in, builds the flow and sets the secret ([runbook](face-login-setup.md)). The [Keycloak setup guide](https://github.com/mosip-asia/dpi-register-id/blob/5e0b3df5df1fc5d79a9b277b6a361b0a68d15074/docs/kit-keycloak-setup.md) describes the same steps by hand. Routine application upgrades retain the secret. If Keycloak's pod is replaced, run `face-login` again to reinstall the plug-in JAR.

For a standalone Helm install, include a nonempty `FACE_LOGIN_REDEEM_SECRET` in `existingSecret` alongside the keys listed in the vendored chart README. The chart requires this key before the pod can start. Sandbox Kit generates it automatically.

For this Kit's supported application workflow, see [Using your sandbox](../../../docs/USING-YOUR-SANDBOX.md#update-register-id-without-redeploying-mosip).
