# Third-party material

The kit itself is licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). The files below come from other projects and keep their own terms. Their exact bytes are pinned by SHA-256 in the manifests next to them (`terraform/upstream/*/source-manifest.json` and the `*.json` records in `terraform/upstream/`).

| Files | Source | Pinned commit or version | Licence |
|---|---|---|---|
| Files under `terraform/upstream/infra-esignet/`, `infra-external/`, `infra-mosip/` and `infra-prerequisites/`, copied as listed in their manifests; `infra-foundation/.../rke2-playbook.yml`; the `infra-observation` Rancher integration script and Ansible playbooks | [mosip/infra](https://github.com/mosip/infra) | `9b708fefbda9af5dd0b566317a2ce3b25d76dfe9` | see the note below |
| The five `istio-addons` chart archives under `terraform/upstream/charts/` | [mosip/infra](https://github.com/mosip/infra), `Helmsman/utils/istio-addons/` | same commit | see the note below |
| `terraform/modules/istio-gateway/chart/` (modified by the kit; see `terraform/upstream/infra-istio-gateway.json`) | [mosip/infra](https://github.com/mosip/infra), `Helmsman/utils/istio-gateway/` | same commit | see the note below |
| The RKE2 and NGINX templates under `terraform/upstream/infra-foundation/` and the Keycloak files under `terraform/upstream/infra-observation/observation/` | [mosip/k8s-infra](https://github.com/mosip/k8s-infra) | `3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1` | MPL-2.0 |
| The `istio-operator` 1.22.0 chart archive under `terraform/upstream/charts/` | [istio/istio](https://github.com/istio/istio) | `1.22.0` | Apache-2.0 |
| `terraform/upstream/infra-prerequisites/utils/httpbin/deployment.yaml` | Istio, by way of mosip/infra | as mosip/infra above | Apache-2.0 (Copyright Istio Authors, per its header) |

**Licence note for mosip/infra.** The pinned commit carries no licence file. The project added a Mozilla Public License 2.0 `LICENSE` to its `develop` branch on 2 November 2026. Written permission to use code from the pinned commit has been obtained. The permission should be retained with the release records; its terms govern that permission.

Helm charts, container images, binaries and Python packages that the kit **downloads at run time** are not part of this repository. Their versions and digests are recorded in `upstream-lock.json`, and each is used under its own licence.

Under MPL-2.0, a file that is covered by it stays covered by it, including the kit's changes to that file. MPL-2.0 applies file by file, so such files can sit beside Apache-2.0 files in one repository.

## Credits

The way the kit splits and orders the monitoring and Istio add-on Helm releases follows the design of [alan-turing-institute/automating-mosip-deployment](https://github.com/alan-turing-institute/automating-mosip-deployment) (`44d1186362f1b1a2c2c2ca0774307d3ff6db438a`). No code from that repository is included: the kit's Terraform modules were written for the kit, and only the standard chart and release names are shared.
