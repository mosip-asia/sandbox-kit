#!/usr/bin/env python3
"""Offline source inventory, not a Terraform evaluator or deployment acceptance test.

Read only committed, allowlisted source paths and five explicitly named local
correction files. Never read runtime tfvars, state, plans, keys or credentials.
Uses Python's standard library and Ruby's YAML parser; no downloads or init/apply.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess

ALLEN_REV = "44d1186362f1b1a2c2c2ca0774307d3ff6db438a"
INFRA_REV = "9b708fefbda9af5dd0b566317a2ce3b25d76dfe9"
BASE = "terraform/mosip_deployment"
CORRECTIONS = [
    f"{BASE}/mosip/main.tf", f"{BASE}/mosip/terraform.tf",
    f"{BASE}/modules/minio/main.tf", f"{BASE}/modules/kafka/ui-values.yaml",
    "utils/test-internal-endpoints.sh",
]
ALIASES = {"mosip": "https://mosip.github.io/mosip-helm",
           "bitnami": "https://charts.bitnami.com/bitnami"}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def mask(text):
    """Hide strings/comments/heredocs while retaining offsets and structural braces."""
    pattern = r'<<-?(\w+)[^\n]*\n.*?^\s*\1\s*$|"(?:\\.|[^"\\])*"|/\*.*?\*/|\#[^\n]*|//[^\n]*'
    return re.sub(pattern, lambda m: re.sub(r"[^\n]", " ", m[0]),
                  text, flags=re.M | re.S)


def blocks(text, kind):
    hidden = mask(text)
    labels = r'\s+"([^"\n]+)"' * (2 if kind == "resource" else 1)
    pattern = rf'(?m)^\s*{kind}{labels}\s*\{{' if kind not in ("locals", "set") else rf'(?m)^\s*{kind}\s*\{{'
    for match in re.finditer(pattern, text):
        start = text.index("{", match.start(), match.end())
        if hidden[start] != "{" or kind not in hidden[match.start():start]:
            continue
        depth, end = 1, start + 1
        while depth and end < len(text):
            depth += (hidden[end] == "{") - (hidden[end] == "}")
            end += 1
        if depth:
            raise ValueError(f"Unbalanced {kind} block")
        yield match.groups(), text[start + 1:end - 1], text.count("\n", 0, match.start()) + 1


def attrs(body):
    hidden, result, depth, offset = mask(body), {}, 0, 0
    for line in body.splitlines(keepends=True):
        clean = hidden[offset:offset + len(line)]
        match = re.match(r"[ \t]*(\w+)[ \t]*=[ \t]*", line) if re.match(r"[ \t]*\w+[ \t]*=", clean) else None
        if depth == 0 and match:
            expr = line[match.end():].strip()
            # Remove only trailing comments outside quoted strings.
            expr = re.sub(r'("(?:\\.|[^"\\])*")|\s+(?:#|//).*',
                          lambda m: m[1] or "", expr)
            result[match[1]] = expr
        depth += clean.count("{") - clean.count("}")
        offset += len(line)
    return result


def resolve(expr, env, local=None, trail=()):
    if expr is None:
        return None
    expr = expr.strip()
    if expr in trail:
        return None
    if expr in ("true", "false"):
        return expr == "true"
    if re.fullmatch(r"-?\d+(?:\.\d+)?", expr):
        return expr
    if expr.startswith('"') and expr.endswith('"'):
        try:
            value = json.loads(expr)
        except ValueError:
            return None
        for variable in re.findall(r"\$\{(var\.\w+)\}", value):
            replacement = resolve(variable, env, local, trail + (expr,))
            if replacement is None:
                return None
            value = value.replace("${" + variable + "}", str(replacement))
        return value
    if re.fullmatch(r"var\.\w+", expr):
        return resolve(env.get(expr[4:]), env, local, trail + (expr,))
    if re.fullmatch(r"local\.[\w.]+", expr):
        return resolve((local or {}).get(expr[6:]), env, local, trail + (expr,))
    ternary = re.fullmatch(r"(var\.\w+)\s*\?\s*(\d+)\s*:\s*(\d+)", expr)
    if ternary:
        condition = resolve(ternary[1], env, local, trail + (expr,))
        return ternary[2 if condition else 3] if isinstance(condition, bool) else None
    return None


def local_members(body):
    """Flatten literal local object members; keep nonliteral expressions unresolved."""
    hidden, objects, result = mask(body), [], dict(attrs(body))
    for match in re.finditer(r"(?m)^[ \t]*(\w+)[ \t]*=[ \t]*\{", body):
        start = body.index("{", match.start(), match.end())
        if hidden[start] != "{":
            continue
        depth, end = 1, start + 1
        while depth and end < len(body):
            depth += (hidden[end] == "{") - (hidden[end] == "}")
            end += 1
        prefix = ".".join([o[2] for o in objects if o[0] < start < o[1]] + [match[1]])
        objects.append((start, end, match[1]))
        result.update({f"{prefix}.{key}": value for key, value in attrs(body[start + 1:end - 1]).items()})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allen", type=Path, required=True)
    parser.add_argument("--infra", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    provenance = []

    def yaml_document(text):
        return json.loads(subprocess.check_output(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(STDIN.read, aliases: true))"],
            input=text, text=True))

    def read(which, path):
        repo, rev = (args.allen, ALLEN_REV) if which == "allen" else (args.infra, INFRA_REV)
        text = git(repo, "show", f"{rev}:{path}")
        provenance.append({"source": which, "revision": rev, "path": path,
                           "sha256": digest(text), "git_blob": git(repo, "rev-parse", f"{rev}:{path}").strip()})
        return text

    source_files = git(args.allen, "ls-tree", "-r", "--name-only", ALLEN_REV, BASE).splitlines()
    tf_files = [p for p in source_files if p.endswith(".tf")]
    texts = {p: read("allen", p) for p in tf_files}
    root_values = attrs(read("allen", f"{BASE}/terraform.tfvars.tmp"))
    rows, calls, code_inventory = [], [], []
    for layer in ("infra", "mosip"):
        layer_paths = [p for p in tf_files if str(Path(p).parent) == f"{BASE}/{layer}"]
        root_env = {}
        for p in layer_paths:
            for (name,), body, _ in blocks(texts[p], "variable"):
                root_env[name] = attrs(body).get("default")
        root_env.update(root_values)
        for p in layer_paths:
            for (name,), body, line in blocks(texts[p], "module"):
                params = attrs(body)
                source = resolve(params.get("source"), root_env)
                if not source or not source.startswith("../modules/"):
                    continue
                # Resolve relative path lexically, without reading the filesystem.
                module_dir = str(Path(BASE) / "modules" / source.split("../modules/", 1)[1])
                module_paths = [q for q in tf_files if str(Path(q).parent) == module_dir]
                env = {}
                for q in module_paths:
                    for (variable,), vb, _ in blocks(texts[q], "variable"):
                        env[variable] = attrs(vb).get("default")
                for key, expression in params.items():
                    value = resolve(expression, root_env)
                    if value is not None:
                        env[key] = json.dumps(value) if isinstance(value, (str, bool)) else str(value)
                parent_count = resolve(params.get("count", "1"), root_env)
                calls.append({"layer": layer, "module": name, "source": source,
                              "enabled": None if parent_count is None else parent_count != "0",
                              "source_path": p, "line": line})
                for q in module_paths:
                    locals_flat = {}
                    for _, lb, _ in blocks(texts[q], "locals"):
                        locals_flat.update(local_members(lb))
                    for (rtype, resource), rb, rline in blocks(texts[q], "resource"):
                        ra = attrs(rb)
                        code_inventory.append({"layer": layer, "module": name, "type": rtype,
                                               "resource": resource, "source_path": q, "line": rline})
                        if rtype != "helm_release":
                            continue
                        chart = resolve(ra.get("chart"), env, locals_flat)
                        version = resolve(ra.get("version"), env, locals_flat)
                        version_source = "resource_expression"
                        if version is None and chart and chart.startswith("${path.module}/"):
                            metadata_path = module_dir + chart[len("${path.module}"):] + "/Chart.yaml"
                            metadata = read("allen", metadata_path)
                            version_match = re.search(r"(?m)^version:\s*(.+?)\s*$", metadata)
                            version = version_match[1].strip('"\'') if version_match else None
                            version_source = metadata_path
                        repository = resolve(ra.get("repository"), env, locals_flat)
                        if chart and "/" in chart and not chart.startswith(("$", "/", "http")):
                            alias, chart = chart.split("/", 1)
                            repository = repository or ALIASES.get(alias, alias)
                        repository = ALIASES.get(repository, repository)
                        count = resolve(ra.get("count", "1"), env, locals_flat)
                        enabled = False if parent_count == "0" or count == "0" else (True if parent_count is not None and count is not None else None)
                        rows.append({"layer": layer, "module": name, "resource": resource,
                                     "release": resolve(ra.get("name"), env, locals_flat),
                                     "chart": chart, "version": version, "repository": repository,
                                     "version_source": version_source,
                                     "set_keys": sorted({str(resolve(attrs(sb).get("name"), env, locals_flat))
                                                         for _, sb, _ in blocks(rb, "set")}),
                                     "chart_expression": ra.get("chart"), "version_expression": ra.get("version"),
                                     "enabled_from_template": enabled, "source_path": q, "line": rline})
    # Fail closed rather than silently accepting a broken inventory parser.
    declared = sum(len([1 for (rt, _), _, _ in blocks(t, "resource") if rt == "helm_release"])
                   for p, t in texts.items() if "/modules/" in p and "/charts/" not in p and "/chart/" not in p)
    if len(rows) != declared:
        raise ValueError(f"Inventory incomplete: extracted {len(rows)} of {declared} declared Helm resources")

    profiles, hooks, comparisons, configuration, excluded_profiles = {}, [], [], {}, {}
    database_template = yaml_document(read("allen", f"{BASE}/modules/postgres/init_values.yaml"))
    configuration["allen"] = {
        "config_repo": resolve(root_values.get("config_server_git_repo_uri"), root_values),
        "config_ref": resolve(root_values.get("config_server_git_repo_version"), root_values),
        "database_branches": {k: v.get("branch") for k, v in database_template["databases"].items()},
        "database_enabled": {k: v.get("enabled") for k, v in database_template["databases"].items()},
        "database_ports": sorted({v.get("port") for v in database_template["databases"].values()}),
        "database_placement": "in_cluster_postgresql_helm_release_enabled_in_template",
        "note": "These are committed source templates, not the actual historical deployed configuration.",
    }
    allen_platform = read("allen", "ansible/infra_deployment/inventory/group_vars/all.yml.tmp")
    configuration["allen"]["platform_versions"] = {
        key: re.search(rf'(?m)^{key}:\s*"([^"\n]+)"', allen_platform)[1]
        for key in ("rke2_version", "istio_version")
    }
    configuration["allen"]["platform_versions"]["longhorn_version"] = resolve(root_values.get("longhorn_version"), root_values)
    infra_platform = attrs(read("infra", "terraform/implementations/aws/infra/profiles/mosip/aws.tfvars"))
    configuration["infra_aws_profile"] = {
        key: resolve(infra_platform.get(key), infra_platform)
        for key in ("rke2_version", "k8s_infra_branch", "mosip_infra_branch", "enable_postgresql_setup",
                    "enable_activemq_setup", "k8s_control_plane_node_count", "k8s_etcd_node_count", "k8s_worker_node_count")
    }
    for profile in ("mosip-platform-java11", "mosip-platform-java21"):
        releases = []
        for layer in ("prereq", "external", "mosip", "testrigs"):
            path = f"Helmsman/dsf/{profile}/{layer}-dsf.yaml"
            text = read("infra", path)
            document = yaml_document(text)
            if layer == "external":
                settings = document["apps"]["postgres-init"].get("set") or {}
                configuration[profile] = {
                    "database_branches": {k.split(".")[1]: v for k, v in settings.items() if k.endswith(".branch")},
                    "database_ports": sorted({v for k, v in settings.items() if k.endswith(".port")}),
                    "in_cluster_postgres_enabled": document["apps"]["postgres"]["enabled"],
                }
            for name, app in document.get("apps", {}).items():
                chart = app.get("chart", "")
                repository = None
                if not chart.startswith("$") and "/" in chart:
                    alias, chart = chart.split("/", 1)
                    repository = document.get("helmRepos", {}).get(alias)
                overrides = app.get("set") or {}
                # Persist key names only, never values (including public example secrets).
                entry = {"profile": profile, "layer": layer, "release": name,
                         "chart": chart, "repository": repository, "version": str(app.get("version", "")),
                         "enabled": app.get("enabled", False), "priority": app.get("priority"),
                         "set_keys": sorted(overrides), "values_files": app.get("valuesFiles") or ([app["valuesFile"]] if app.get("valuesFile") else []),
                         "hook_events": sorted((app.get("hooks") or {}).keys()),
                         "source_path": path, "line": next((i for i, ln in enumerate(text.splitlines(), 1) if ln == f"  {name}:" and i > text[:text.find("apps:")].count("\n")), None)}
                releases.append(entry)
                for event, command in (app.get("hooks") or {}).items():
                    paths = re.findall(r"\$WORKDIR/([\w/.-]+\.sh)", str(command))
                    hooks.append({"profile": profile, "layer": layer, "release": name,
                                  "event": event, "script_paths": ["Helmsman/" + p for p in paths],
                                  "inline_command": not bool(paths)})
        profiles[profile] = releases
        # eSignet DSFs are inventoried as explicit exclusions, not counted as missing modules.
        excluded = yaml_document(read("infra", f"Helmsman/dsf/{profile}/esignet-dsf.yaml"))
        excluded_profiles[profile] = {name: {k: app.get(k) for k in ("chart", "version", "enabled")}
                                      for name, app in excluded.get("apps", {}).items()}
        for entry in releases:
            if not entry["enabled"]:
                continue
            candidates = [r for r in rows if r["release"] == entry["release"]]
            matched_by = "release"
            if not candidates:
                candidates = [r for r in rows if r["chart"] == entry["chart"]]
                matched_by = "chart"
            versions = sorted({str(r["version"]) for r in candidates if r["version"] is not None})
            if not candidates:
                status = "no_helm_resource_match"
            elif any(r["chart"] != entry["chart"] for r in candidates):
                status = "chart_differs"
            elif not versions:
                status = "unresolved_allen_version"
            elif versions != [entry["version"]]:
                status = "version_differs"
            else:
                status = "same_chart_version_only"
            comparisons.append({"profile": profile, "layer": entry["layer"], "release": entry["release"],
                                "infra_chart": entry["chart"], "infra_version": entry["version"],
                                "infra_repository": entry["repository"],
                                "allen_charts": ";".join(sorted({str(r["chart"]) for r in candidates})),
                                "allen_versions": ";".join(versions), "match_by": matched_by if candidates else "none",
                                "allen_repositories": ";".join(sorted({str(r["repository"]) for r in candidates})),
                                "repository_comparison": "same_locator" if candidates and all(r["repository"] == entry["repository"] for r in candidates) else "different_or_local_review_required",
                                "status": status,
                                "scope": "verification_tooling" if entry["layer"] == "testrigs" else "reference_deployment",
                                "infra_source": entry["source_path"],
                                "allen_sources": ";".join(sorted({r["source_path"] for r in candidates}))})
    # Hash all referenced public hook scripts, without copying script bodies or outputs.
    for path in sorted({p for h in hooks for p in h["script_paths"]}):
        read("infra", path)
    for profile in profiles:
        for path in sorted({p.replace("$WORKDIR/", "Helmsman/") for r in profiles[profile] for p in r["values_files"]}):
            contents = read("infra", path)
            if "/config-server-values" in path:
                values = yaml_document(contents)
                config = (values.get("spring_profiles", {}).get("spring_compositeRepos") or [values.get("gitRepo", {})])[0]
                configuration[profile].update({"config_repo": config.get("uri"), "config_ref": config.get("version")})
    for path in [".github/workflows/helmsman_mosip.yml", ".github/workflows/helmsman_external.yml",
                 "terraform/modules/aws/aws-main.tf", "terraform/modules/aws/nfs-setup/nfs-setup-main.tf",
                 "terraform/modules/aws/postgresql-setup/main.tf",
                 "terraform/modules/aws/postgresql-setup/postgresql-setup.sh",
                 "Helmsman/utils/copy-cm-and-secrets/copy_cm_func.sh"]:
        read("infra", path)
    for path in CORRECTIONS:
        original = git(args.allen, "show", f"{ALLEN_REV}:{path}")
        current = (args.allen / path).read_text()
        provenance.append({"source": "allen_local_correction", "path": path,
                           "base_revision": ALLEN_REV, "base_sha256": digest(original),
                           "sha256": digest(current), "differs": original != current,
                           "deployment_status": "see historical verification record; worktree hash alone proves no application"})

    result = {"schema_version": 1, "recorded_date": "2026-10-17",
              "sources": {"allen": ALLEN_REV, "infra_demo": INFRA_REV},
              "scope": {"profiles": ["hackathon", "rdi-reference"], "esignet": "excluded_now_optional_future",
                        "hackathon_service_list": "pending", "java_variant": "mosip-platform-java21",
                        "java_variant_decision_date": "2026-10-17", "java_variant_decision_source": "user_confirmation",
                        "java_variants_compared": ["mosip-platform-java11", "mosip-platform-java21"]},
              "limitations": ["Source comparison only, not runtime parity or chart package integrity verification.",
                              "Allen inventory resolves direct variable/literal pins from committed example inputs and defaults; not actual historical runtime tfvars.",
                              "Local corrections are fingerprinted separately; no private configuration or state is read.",
                              "HCL scanner is intentionally limited; unresolved expressions are preserved and counted, not guessed.",
                              "Matching chart/version does not establish equivalent repositories, values, images, bootstrap or behavior.",
                              "Missing Helm-resource matches may be implemented by Ansible, Terraform resources, scripts or local charts."],
              "allen_modules": calls, "allen_releases": rows, "allen_resource_inventory": code_inventory,
              "configuration": configuration,
              "excluded_esignet_dsfs": excluded_profiles,
              "infra_profiles": profiles, "infra_hooks": hooks, "comparisons": comparisons,
              "generator_sha256": digest(Path(__file__).read_text()),
              "input_provenance": sorted({(p["source"], p["path"]): p for p in provenance}.values(), key=lambda p: (p["source"], p["path"]))}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "comparison.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    with (args.output / "releases.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(comparisons[0]))
        writer.writeheader()
        writer.writerows(comparisons)
    with (args.output / "bootstrap.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["profile", "layer", "release", "event", "script_paths", "inline_command"])
        writer.writeheader()
        writer.writerows({**h, "script_paths": ";".join(h["script_paths"])} for h in hooks)
    summary = {p: {s: sum(x["status"] == s for x in comparisons if x["profile"] == p)
                   for s in sorted({x["status"] for x in comparisons if x["profile"] == p})}
               for p in profiles}
    print(json.dumps({"allen_module_calls": len(calls), "allen_helm_resources": len(rows),
                      "unresolved_chart": sum(r["chart"] is None for r in rows),
                      "unresolved_version": sum(r["version"] is None for r in rows),
                      "comparisons": summary, "files_written": ["comparison.json", "releases.csv", "bootstrap.csv"]}, indent=2))


if __name__ == "__main__":
    main()
