#!/usr/bin/env python3
"""Read-only network diagnostic for the pod-to-support-host PostgreSQL failure, run from the orchestrator.

It runs a fixed list of read-only commands on the control node and the support host over SSH, at one checkpoint
(`hosts`: before the platform stage, or `platform`: right after it, followed by a timed series). The pod network is
probed from the node itself: the host's own bash runs inside a pod's network namespace (`nsenter`), so no pod image
needs a shell. Nothing is created, changed, restarted or read from a secret; every command is a literal from this file
with only a validated private IP substituted. A missing tool is reported as `not run`, never guessed. The output is
retained under SSE-KMS in the chain's evidence as raw tables; it concludes nothing.
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

PORTS = (5433, 22, 6443, 2049)
SERIES_SECONDS, SERIES_COUNT = 60, 30
CRICTL = 'sudo /var/lib/rancher/rke2/bin/crictl --runtime-endpoint unix:///run/k3s/containerd/containerd.sock'
POD_NAMES = ('istio-operator', 'rke2-coredns')           # the first one present supplies the pod network namespace
KUBECTL = 'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml --request-timeout=15s'
MAX_OUTPUT = 200_000
# A command may start only with one of these; nothing else is ever sent. (Assignments and the loop/test keywords are the
# literals of this file's own snippets.)
READ_ONLY = ('echo', 'for', 'printf', 'ip', 'sudo ip', 'timeout', 'sudo nsenter', 'sudo nstat', 'sudo iptables-save', 'sudo nft list',
             'sudo journalctl', 'sudo sysctl', 'sysctl', 'ss', 'systemctl is-active', 'getent', 'PID=', 'ALL=', 'sudo /var/lib/rancher/rke2/bin/kubectl',
             'sudo /var/lib/rancher/rke2/bin/crictl', 'command', 'conntrack', 'sudo conntrack', 'sudo iptables-legacy-save', 'cat /proc/',
             'GW=', 'DNS=', 'POD=', 'sudo grep -nE', 'sudo -u postgres psql')
# Whole-command checks, applied to every word of the command (quoted or not). A word is a run of letters, digits, `/`, `.`
# and `-`, so `/run/k3s` or `startTime` never match a verb.
FORBIDDEN_WORD = re.compile(r'(?<![\w/.-])(rm|mv|cp|dd|kill|pkill|reboot|shutdown|curl|wget|tee|chmod|chown|mkdir|touch|truncate|mount|umount|'
                            r'apply|create|delete|patch|replace|edit|exec|drain|cordon|scale|annotate|label|rollout|rmp|rmi|stop|stopp|run|runp|'
                            r'start|restart|reload|enable|disable|flush|add|del|set|change|pull|update|secrets?)(?![\w/.-])')
TOOL_RULES = (re.compile(r'iptables\s'), re.compile(r'nft\s+(?!list\b)'), re.compile(r'systemctl\s+(?!is-active\b)'),
              re.compile(r'sysctl\s[^;|]*='), re.compile(r'\bcat\s+(?!/proc/)'), re.compile(r'kubectl\b(?!(?:\s+--[\w-]+(?:=\S+)?)*\s+(?:get|describe|logs)\s)'), re.compile(r'(?<![\w-])ip\s+-?\d?\s*(link|addr|route\s+(add|del|replace))'))
REDIRECT = re.compile(r'(?<![<0-9])>(?!&)')   # no file output (the /dev/tcp test uses `<`; `2>&1` has `&` after it)


class DiagnosticRefused(Exception):
    """Carries a fixed reason label only."""


SENSITIVE = re.compile(r'(?i)(password|passwd|secret|token|credential|private key|BEGIN [A-Z ]*KEY|authorization:|bearer |api[_-]?key)')


def scrub(text):
    """Nothing sensitive should be in these tables; any line that looks like it is replaced before it can be retained."""
    return '\n'.join('[line removed: looked sensitive]' if SENSITIVE.search(line) else line for line in text.split('\n'))


def private_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise DiagnosticRefused('invalid_address') from None
    if address.version != 4 or address not in ipaddress.ip_network('10.0.0.0/16'):
        raise DiagnosticRefused('address_outside_the_vpc')
    return str(address)


def tcp(ip, port):
    return "timeout 5 bash -c '</dev/tcp/%s/%d'; echo rc=$?" % (ip, port)


def in_pod(command):
    """Run `command` in the network namespace of the first present pod of POD_NAMES, using the host's own tools."""
    return ('PID=; for n in %s; do ID=$(%s pods --name $n --state Ready -q | head -1); '
            '[ -n "$ID" ] && PID=$(%s inspectp "$ID" | python3 -c \'import sys, json; print(json.load(sys.stdin)["info"]["pid"])\') && POD=$n && break; done; '
            '[ -n "$PID" ] || { echo "no pod namespace available"; exit 0; }; echo "pod=$POD pid=$PID"; sudo nsenter -t "$PID" -n %s'
            % (' '.join(POD_NAMES), CRICTL, CRICTL, command))


POD_SWEEP_CAP = 40
CHECKPOINTS = ('hosts', 'platform', 'mosip', 'routing', 'workload')

# The front NGINX on the support host, read by one fixed command: only the lines that name a listener, a host or an upstream.
NGINX_FRONT = "sudo grep -nE '^\\s*(listen|server_name|proxy_pass|upstream|server\\s+[0-9])' /etc/nginx/nginx.conf"
ROUTING_CAP = 400
# Services probed from a pod's network namespace: the mesh ingress services and cluster DNS. Names only; the address is read live.
POD_TO_SERVICE = (('istio-system', 'istio-ingressgateway', 80), ('istio-system', 'istio-ingressgateway', 443),
                  ('istio-system', 'istio-ingressgateway-internal', 80), ('istio-system', 'istio-ingressgateway-internal', 443),
                  ('kube-system', 'rke2-coredns-rke2-coredns', 53))


def _jsonpath(kind, fields, namespaces='-A'):
    cells = '|'.join('{%s}' % f for f in fields)
    return (KUBECTL + ' get %s %s -o jsonpath=\'{range .items[*]}%s{"\\n"}{end}\' | head -n %d' % (kind, namespaces, cells, ROUTING_CAP))


def routing_items(domain):
    """Read-only routing tables: Gateways, VirtualServices, Services, Endpoints, ingress pods, the front NGINX, and pod-to-service TCP."""
    names = ' '.join('%s.%s' % (label, domain) for label in ('api', 'prereg', 'pmp', 'admin', 'iam', 'esignet', 'minio', 'postgres'))
    items = [
        ('routing-gateways', 'control', _jsonpath('gateways.networking.istio.io', ['.metadata.namespace', '.metadata.name', '.spec.selector', '.spec.servers[*].hosts'])),
        ('routing-virtualservices', 'control', _jsonpath('virtualservices.networking.istio.io', ['.metadata.namespace', '.metadata.name', '.spec.hosts', '.spec.gateways',
                                                                                            '.spec.http[*].route[*].destination.host'])),
        ('routing-services', 'control', _jsonpath('services', ['.metadata.namespace', '.metadata.name', '.spec.type', '.spec.clusterIP', '.spec.ports[*].port'])),
        ('routing-endpoints', 'control', _jsonpath('endpoints', ['.metadata.namespace', '.metadata.name', '.subsets[*].addresses[*].targetRef.name',
                                                                 '.subsets[*].notReadyAddresses[*].targetRef.name'])),
        ('routing-ingress-pods', 'control', _jsonpath('pods', ['.metadata.name', '.status.phase', '.status.containerStatuses[*].ready'], '-n istio-system')),
        ('routing-nginx-front', 'support', NGINX_FRONT),
        ('routing-getent-hosts', 'control', 'getent hosts %s' % names),
    ]
    for namespace, service, port in POD_TO_SERVICE:
        items.append(('routing-pod-tcp-%s-%d' % (service, port), 'control',
                      'GW=$(%s get service %s -n %s -o jsonpath=\'{.spec.clusterIP}\'); [ -n "$GW" ] || { echo "service address unavailable"; exit 0; }; ' % (KUBECTL, service, namespace) +
                      in_pod("timeout 5 bash -c '</dev/tcp/'\"$GW\"'/%d'; echo rc=$?" % port)))
    return items


WORKLOAD_NAME = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,60}[a-z0-9])?\Z')
WORKLOAD_NAMESPACE_DENIED = ('kube-', 'cattle-', 'fleet-', 'rancher', 'cert-manager', 'istio-system', 'calico', 'tigera')   # platform namespaces: the MOSIP ones are read, these are not
# The keymanager's key aliases (application id, reference id, times, thumbprints: no key material), read on the support host as the local postgres user. One fixed literal,
# bounded in rows and width; `assert_read_only` accepts this exact text and no other `sudo -u postgres` command.
KEY_ALIAS_READ = ("sudo -u postgres psql -p 5433 -d mosip_keymgr -At -F '|' -c 'select * from keymgr.key_alias order by key_gen_dtimes' 2>&1 | cut -c1-400 | head -n 100")
WORKLOAD_LOG_LINES = 2000
WORKLOAD_LOG_BYTES = 8_000_000         # kept per log read: the END (`tail -c` on the node, and again here)
MAX_WORKLOAD_OUTPUT = 9_000_000


HSM_NAMESPACE, HSM_CONTAINER, HSM_TOKEN_DIR = 'softhsm', 'softhsm', '/softhsm/tokens/'
HSM_LABEL = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
HSM_FORBIDDEN_OUTPUT = ''           # nothing is printed from an object file: only how many files mention a label, and how many object files exist


def hsm_resolve(instance):
    return ('POD=$(' + KUBECTL + ' get pods -n ' + HSM_NAMESPACE + ' -l app.kubernetes.io/instance=' + instance + ' --sort-by=.metadata.creationTimestamp -o jsonpath=\'{.items[-1:].metadata.name}\'); '
            '[ -n "$POD" ] || { echo "no pod found for the selector"; exit 0; }; ')


def hsm_commands(instance, label):
    """The two fixed reads run INSIDE the SoftHSM container (the only `exec` the diagnostic ever sends). Nothing is printed from a file and no value is read out: only numbers.
    Every failure prints `error=...` (a missing token directory, a grep or find that failed): a failed command can never look like a count of zero.
    1. label_files: how many token files mention the key label (SoftHSM's file store keeps CKA_LABEL as plain bytes of the object file, so a fixed-string search finds it; a
       duplicate-labelled secret key shows as a count above one).
    2. the positive control: object files, files that carry ANY uuid-shaped label (the six key pairs' labels are uuids, so a value above zero proves a label is detectable
       this way), and database files (a database backend would keep every object in one file, and the label count could not count objects)."""
    base = hsm_resolve(instance) + KUBECTL + ' exec "$POD" -n ' + HSM_NAMESPACE + ' -c ' + HSM_CONTAINER + ' -- sh -c '
    guard = 'd=' + HSM_TOKEN_DIR + '; [ -d "$d" ] || { echo "error=no_token_directory"; exit 0; }; '
    count = (guard + 'out=$(grep -rlF -- ' + label + ' "$d" 2>&1); rc=$?; if [ $rc -eq 0 ]; then echo "label_files=$(printf "%s\\n" "$out" | wc -l)"; '
             'elif [ $rc -eq 1 ]; then echo label_files=0; else echo "error=grep_rc_$rc"; fi')
    control = (guard + 'o=$(find "$d" -name "*.object" 2>&1); rc=$?; [ $rc -eq 0 ] || { echo "error=find_rc_$rc"; exit 0; }; n=$(printf "%s\\n" "$o" | grep -c object); '
               'u=$(grep -rlE "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" "$d" 2>/dev/null | wc -l); '
               'b=$(find "$d" -name "*.db" 2>/dev/null | wc -l); echo "object_files=$n uuid_labelled_files=$u database_files=$b"')
    times = (guard + 'find "$d" -name "*.object" -exec stat -c "%y %s %n" {} + 2>&1 | sed "s#$d##" | sort || echo "error=stat_failed"')
    return base + "'" + count + "'", base + "'" + control + "'", base + "'" + times + "'"


HSM_MODULES = ('/usr/lib/softhsm/libsofthsm2.so', '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so', '/usr/local/lib/softhsm/libsofthsm2.so')


def hsm_list_commands(instance):
    """Two more fixed, read-only reads inside the SoftHSM container, for the object classes and labels the file search cannot see (private and secret objects keep their
    attributes unreadable on disk).
    1. the probe: which PKCS#11 tools and module exist, the two storage lines of the SoftHSM configuration, and the token's slot summary (`softhsm2-util --show-slots`).
    2. the listing: `pkcs11-tool --list-objects` after a login with the token's PIN taken from the container's own environment (`SECURITY_OFFICER_PIN`, the value the chart
       sets from the release secret). The PIN is expanded by the container's shell: it is never in the command text, never printed, and the word pin is rewritten in any tool message and the listing ends with
       an `end_of_listing` line, so an empty or failed listing is never mistaken for an empty token. `--list-objects` prints each object's class, type, label, id and usage, never a key value."""
    base = hsm_resolve(instance) + KUBECTL + ' exec "$POD" -n ' + HSM_NAMESPACE + ' -c ' + HSM_CONTAINER + ' -- sh -c '
    find = 'm=; for f in ' + ' '.join(HSM_MODULES) + '; do [ -f "$f" ] && m=$f && break; done; '
    probe = (find + 'echo "module=${m:-none}"; for t in pkcs11-tool softhsm2-util p11tool; do if command -v $t >/dev/null 2>&1; then echo "tool=$t"; else echo "no_tool=$t"; fi; done; '
             'grep -E "^(directories.tokendir|objectstore.backend)" "$SOFTHSM2_CONF" 2>&1; softhsm2-util --show-slots 2>&1 | grep -v -i -E "pin|pass"')
    listing = (find + '[ -n "$m" ] || { echo "error=no_pkcs11_module"; exit 0; }; command -v pkcs11-tool >/dev/null 2>&1 || { echo "error=no_pkcs11_tool"; exit 0; }; '
               '[ -n "$SECURITY_OFFICER_PIN" ] || { echo "error=no_pin_in_the_container_environment"; exit 0; }; '
               'pkcs11-tool --module "$m" --login --pin "$SECURITY_OFFICER_PIN" --list-objects 2>&1 | sed -e "s/PIN/P-N/g" -e "s/pin/p-n/g"; echo "end_of_listing"')
    return base + "'" + probe + "'", base + "'" + listing + "'"


def is_hsm_count(command):
    """True only for exactly one of the two fixed counts of `hsm_commands`, rebuilt from the instance and label found in the text (a valid UUID label, a validated release)."""
    instance = re.search(r'-l app\.kubernetes\.io/instance=([a-z0-9.-]{1,62}) ', command)
    label = re.search(r'grep -rlF -- ([0-9a-f-]{36}) ', command)
    if not instance or not WORKLOAD_NAME.fullmatch(instance.group(1)):
        return False
    candidates = [hsm_commands(instance.group(1), label.group(1))[0]] if label and HSM_LABEL.fullmatch(label.group(1)) else []
    candidates.append(hsm_commands(instance.group(1), '0' * 8 + '-0000-0000-0000-' + '0' * 12)[1])
    candidates.append(hsm_commands(instance.group(1), '0' * 8 + '-0000-0000-0000-' + '0' * 12)[2])
    candidates.extend(hsm_list_commands(instance.group(1)))
    return command in candidates


def workload_target(namespace, job=None, pod=None, instance=None, key_aliases=False, hsm_label=None):
    """A validated namespace and at least one of a Job, a pod name or a Helm instance label (`app.kubernetes.io/instance`, the release name), or the key-alias read. Nothing
    else reaches a command."""
    for label, value in (('namespace', namespace), ('job', job), ('pod', pod), ('instance', instance)):
        if value is not None and not (isinstance(value, str) and WORKLOAD_NAME.fullmatch(value)):
            raise DiagnosticRefused('invalid_workload_' + label)
    if hsm_label is not None:
        if namespace != HSM_NAMESPACE or not instance or not isinstance(hsm_label, str) or not HSM_LABEL.fullmatch(hsm_label):
            raise DiagnosticRefused('invalid_workload_hsm_label')              # only the SoftHSM namespace, a release, and a UUID label
    if not namespace or not (job or pod or instance or key_aliases):
        raise DiagnosticRefused('workload_target_incomplete')
    if namespace.startswith(WORKLOAD_NAMESPACE_DENIED):
        raise DiagnosticRefused('workload_namespace_not_readable')
    return namespace, job, pod, instance, bool(key_aliases), hsm_label


def workload_items(namespace, job=None, pod=None, instance=None, key_aliases=False, hsm_label=None):
    """Read-only tables for ONE workload: the Job and its pods (state, termination, restarts), the pod's events and description, and the END of the current and previous
    container logs; optionally the keymanager's key aliases. `kubectl get`, `describe` and `logs` on named objects only: no exec, no delete, no restart, no Secret.

    The pod comes from a Job (`job-name=`), a name, or a Helm release label, is resolved ONCE, newest first (`--sort-by=.metadata.creationTimestamp`), and every pod command
    stops when none is found: an empty name would make `describe pod` list the whole namespace."""
    namespace, job, pod, instance, key_aliases, hsm_label = workload_target(namespace, job, pod, instance, key_aliases, hsm_label)
    n = ' -n ' + namespace
    items = []
    if job:
        items += [('workload-job-status', 'control', KUBECTL + ' get job ' + job + n + ' -o jsonpath=\'{.spec.backoffLimit}|{.spec.completions}|{.status.active}|{.status.succeeded}|{.status.failed}|{.status.startTime}|{.status.conditions[*].type}|{.status.conditions[*].reason}{"\\n"}\''),
                  ('workload-job-describe', 'control', KUBECTL + ' describe job ' + job + n + ' | tail -n 60'),
                  ('workload-job-pods', 'control', KUBECTL + ' get pods' + n + ' -l job-name=' + job + ' --sort-by=.metadata.creationTimestamp -o wide')]
    if pod or job or instance:
        selector = ('job-name=' + job) if job else ('app.kubernetes.io/instance=' + instance) if instance else None
        if pod is None:
            if not job:
                items.append(('workload-instance-pods', 'control', KUBECTL + ' get pods' + n + ' -l ' + selector + ' --sort-by=.metadata.creationTimestamp -o wide'))
            resolve = ('POD=$(' + KUBECTL + ' get pods' + n + ' -l ' + selector + ' --sort-by=.metadata.creationTimestamp -o jsonpath=\'{.items[-1:].metadata.name}\'); '
                       '[ -n "$POD" ] || { echo "no pod found for the selector"; exit 0; }; ')
        else:
            resolve = 'POD=' + pod + '; '
        ref = '"$POD"'
        tail = ' | tail -c %d' % WORKLOAD_LOG_BYTES
        items += [('workload-pod-states', 'control', resolve + KUBECTL + ' get pod ' + ref + n + ' -o jsonpath=\'{range .status.containerStatuses[*]}{.name}|{.restartCount}|{.state}|{.lastState}{"\\n"}{end}{range .status.initContainerStatuses[*]}init {.name}|{.restartCount}|{.state}{"\\n"}{end}\''),
                  ('workload-pod-describe', 'control', resolve + KUBECTL + ' describe pod ' + ref + n + ' | tail -n 80'),
                  ('workload-pod-events', 'control', resolve + KUBECTL + ' get events' + n + ' --field-selector involvedObject.name=' + ref + ' -o wide | tail -n 30'),
                  ('workload-log-current', 'control', resolve + KUBECTL + ' logs ' + ref + n + ' --all-containers=true --prefix=true --tail=%d' % WORKLOAD_LOG_LINES + tail),
                  ('workload-log-previous', 'control', resolve + KUBECTL + ' logs ' + ref + n + ' --all-containers=true --prefix=true --previous --tail=%d' % WORKLOAD_LOG_LINES + tail)]
    if hsm_label:
        by_label, objects, times = hsm_commands(instance, hsm_label)
        items += [('workload-hsm-label-files', 'control', by_label), ('workload-hsm-object-files', 'control', objects), ('workload-hsm-object-times', 'control', times)]
        probe, listing = hsm_list_commands(instance)
        items += [('workload-hsm-pkcs11-probe', 'control', probe), ('workload-hsm-pkcs11-objects', 'control', listing)]
    if key_aliases:
        items.append(('workload-key-aliases', 'support', KEY_ALIAS_READ))
    for label, role, command in items:
        assert_read_only(command)
    return items


PEM_BLOCK = re.compile(r'-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\Z)', re.S)
PIN_VALUE = re.compile(r'(?i)(\b[\w.-]*(?:pin|pass|passphrase|pwd|passwd|password)["\']?\s*[:=]\s*["\']?)([^\s,;"\'}\]]+)')


def mask_workload(text):
    """The text of a pod read with its secrets masked WITHOUT deleting the line: whole PEM blocks, and the value after `pin=`, `password=`, `passphrase:` and the like.
    A failing HSM line such as CKR_TOKEN_NOT_PRESENT is exactly the evidence wanted, so a line is never dropped for a word it contains."""
    return PIN_VALUE.sub(r'\1<masked>', PEM_BLOCK.sub('<pem removed>', text))


def public_text(text, max_chars=60000, max_line=3000):
    """What may be printed to the job log: `mask_workload`, then the reviewed redaction (tokens, bearer values, URL queries, private paths, long blobs), each line capped
    keeping its start and its end, and the END of the whole kept."""
    import diag_safety
    lines = diag_safety.redact(mask_workload(text)).splitlines()
    kept = [line if len(line) <= max_line else line[:max_line // 2] + ' ...[%d characters cut]... ' % (len(line) - max_line) + line[-max_line // 2:] for line in lines]
    out = '\n'.join(kept)
    return out if len(out) <= max_chars else '[earlier output not shown: the job log keeps the last %d characters; the full masked text is retained]\n' % max_chars + out[-max_chars:]


def every_pod(ip, port, cap=POD_SWEEP_CAP):
    """Probe from the namespace of up to `cap` Ready pods, then say exactly how much of the node that covered.

    The probe runs inside the pod's namespace and prints `probe=ok` or `probe=fail rc=N` itself, so a row without either
    marker means the namespace could not be entered or the command could not run (`exec_failed`), which is different from a
    probe that ran and was refused or timed out (`connect_failed`). One row per examined pod, then one `sweep` line:
    the Ready candidates listed, the cap, pods skipped as host-network or uninspectable, and, of the pods whose namespace
    was reached, how many connected, how many failed to connect, and how many could not execute the probe at all. Nothing
    says "all" unless candidates == executed + host_network with no truncation and no inspect or exec failure."""
    inner = "timeout 3 bash -c \"</dev/tcp/%s/%d\"; R=$?; [ $R = 0 ] && echo probe=ok || echo probe=fail rc=$R" % (ip, port)
    reader = ("python3 -c 'import sys, json; d = json.load(sys.stdin); m = d[\"status\"][\"metadata\"]; "
              "n = d[\"status\"][\"linux\"][\"namespaces\"][\"options\"].get(\"network\", \"POD\"); "
              "print(d[\"info\"][\"pid\"], m[\"namespace\"] + \"/\" + m[\"name\"], n)' 2>/dev/null")
    return ('ALL=$(%(crictl)s pods --state Ready -q); CAND=$(printf "%%s\\n" "$ALL" | grep -c .); HOSTNET=0; INSPECT=0; CONN=0; CFAIL=0; XFAIL=0; '
            'for ID in $(printf "%%s\\n" "$ALL" | head -%(cap)d); do INFO=$(%(crictl)s inspectp "$ID" | %(reader)s); '
            'read PID NAME NET <<< "$INFO"; [ -n "$PID" ] || { INSPECT=$((INSPECT+1)); continue; }; '
            '[ "$NET" = NODE ] && { HOSTNET=$((HOSTNET+1)); continue; }; '
            'OUT=$(sudo nsenter -t "$PID" -n bash -c \'%(inner)s\' 2>/dev/null); '
            'case "$OUT" in *probe=ok*) CONN=$((CONN+1));; *probe=fail*) CFAIL=$((CFAIL+1));; *) XFAIL=$((XFAIL+1)); OUT=exec_failed;; esac; '
            'printf "%%s %%s\\n" "$NAME" "$OUT"; done; '
            'TRUNC=no; [ "$CAND" -gt %(cap)d ] && TRUNC=yes; '
            'echo "sweep candidates=$CAND examined_cap=%(cap)d host_network=$HOSTNET inspect_failed=$INSPECT '
            'executed=$((CONN+CFAIL)) connected=$CONN connect_failed=$CFAIL exec_failed=$XFAIL truncated=$TRUNC"'
            % {'crictl': CRICTL, 'cap': cap, 'reader': reader, 'inner': inner})


def commands(checkpoint, control_ip, support_ip, name):
    """The ordered (label, role, command) list for one checkpoint."""
    if checkpoint not in CHECKPOINTS:
        raise DiagnosticRefused('unknown_checkpoint')
    if checkpoint == 'workload':
        raise DiagnosticRefused('workload_has_its_own_items')       # `workload_items` needs a validated target; `run` builds it
    control_ip, support_ip = private_ip(control_ip), private_ip(support_ip)
    if not re.fullmatch(r'[a-z0-9.-]{1,120}', name):
        raise DiagnosticRefused('invalid_name')
    if checkpoint == 'routing':
        # `name` is postgres.<domain>; the routing tables need the domain only.
        items = routing_items(name.split('.', 1)[1] if '.' in name else name)
        for label, role, command in items:
            assert_read_only(command)
        return items
    tools = 'for t in nsenter nstat arping tcpdump conntrack ss; do printf "%s=" $t; command -v $t || echo missing; done; ls /var/lib/rancher/rke2/bin/crictl 2>&1'
    items = [('tools-control', 'control', tools), ('tools-support', 'support', tools.replace('; ls /var/lib/rancher/rke2/bin/crictl 2>&1', ''))]
    for port in PORTS:
        items.append(('control-host-tcp-%d' % port, 'control', tcp(support_ip, port)))
        items.append(('control-pod-tcp-%d' % port, 'control', in_pod("timeout 5 bash -c '</dev/tcp/%s/%d'; echo rc=$?" % (support_ip, port))))
    items.append(('control-pod-sweep-tcp-5433', 'control', every_pod(support_ip, 5433)))
    items += [
        ('control-neigh-host', 'control', 'ip -4 neigh show to %s; ip -4 route get %s' % (support_ip, support_ip)),
        ('control-neigh-pod', 'control', in_pod('ip -4 neigh show')),
        ('control-route-pod', 'control', in_pod('ip -4 route get %s' % support_ip)),
        ('control-getent-host', 'control', 'getent hosts %s' % shlex.quote(name)),
        ('control-icmp-counters', 'control', 'sudo nstat -az IcmpInDestUnreachs IcmpOutDestUnreachs IpOutNoRoutes'),
        ('control-firewall-iptables-full', 'control', 'sudo iptables-save -c'),
        ('control-firewall-nft-full', 'control', 'sudo nft list ruleset'),
        ('control-firewall-iptables-legacy-full', 'control', 'sudo iptables-legacy-save -c'),
        ('control-arp-stats', 'control', 'cat /proc/net/stat/arp_cache'),
        ('control-conntrack-counts', 'control', 'cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max'),
        ('control-neigh-pressure', 'control', 'ip -4 neigh | wc -l; sysctl net.ipv4.neigh.default.gc_thresh1 net.ipv4.neigh.default.gc_thresh2 '
                                              'net.ipv4.neigh.default.gc_thresh3; sudo journalctl -k -n 60 --no-pager | grep -i -E "neigh|martian|overflow" || echo none'),
        # Each command's own exit status is printed on its own marker line, so the parser never has to guess which command failed.
        ('support-listener', 'support', "ss -ltnH 'sport = :5433'; echo ss-rc=$?; timeout 5 bash -c '</dev/tcp/127.0.0.1/5433'; echo local-rc=$?; "
                                        "systemctl is-active postgresql@15-main; echo svc-rc=$?"),
        ('support-neigh', 'support', 'ip -4 neigh show to %s; ip -4 route get %s' % (control_ip, control_ip)),
        ('support-icmp-counters', 'support', 'sudo nstat -az IcmpInDestUnreachs IcmpOutDestUnreachs IpOutNoRoutes'),
        ('support-firewall-iptables-full', 'support', 'sudo iptables-save -c'),
        ('support-firewall-nft-full', 'support', 'sudo nft list ruleset'),
        ('support-firewall-iptables-legacy-full', 'support', 'sudo iptables-legacy-save -c'),
        ('support-arp-stats', 'support', 'cat /proc/net/stat/arp_cache'),
        ('support-neigh-pressure', 'support', 'ip -4 neigh | wc -l; sudo journalctl -k -n 60 --no-pager | grep -i -E "neigh|martian|overflow" || echo none'),
    ]
    if checkpoint == 'platform':
        items.append(('platform-jobs', 'control', KUBECTL + ' get jobs -n postgres -o json | python3 -c '
                      '\'import sys, json; [print(j["metadata"]["name"], j["status"].get("startTime"), j["status"].get("completionTime")) '
                      'for j in json.load(sys.stdin)["items"]]\''))
        items.append(('platform-postgres-pods', 'control', KUBECTL + ' get pods -n postgres -o wide'))
    if checkpoint == 'mosip':
        # Taken right after a failed MOSIP apply, while the failing pods and jobs still exist. Bounded and read-only.
        items.append(('mosip-postgres-pods', 'control', KUBECTL + ' get pods -n postgres -o wide'))
        items.append(('mosip-pods-not-running', 'control', KUBECTL + ' get pods -A -o wide --field-selector=status.phase!=Running'))
        items.append(('mosip-incomplete-jobs', 'control', KUBECTL + ' get jobs -A | head -n 80'))
        items.append(('mosip-recent-events', 'control', KUBECTL + ' get events -A --sort-by=.lastTimestamp | tail -n 80'))
    for label, role, command in items:
        assert_read_only(command)
    return items


def assert_read_only(command):
    """Refuse any command that is not a literal read-only one: allowed first word, no mutating verb, no file output."""
    stripped = command.strip()
    if ' exec ' in stripped:
        if is_hsm_count(stripped):
            return command                   # the one fixed in-container count; everything else containing exec is refused below
        raise DiagnosticRefused('command_not_read_only')
    if stripped.startswith('sudo grep') and stripped != NGINX_FRONT:
        raise DiagnosticRefused('command_not_read_only')
    if stripped.startswith('sudo -u postgres') and stripped != KEY_ALIAS_READ:
        raise DiagnosticRefused('command_not_read_only')           # the one database read is a fixed literal
    if (not stripped.startswith(READ_ONLY) or FORBIDDEN_WORD.search(stripped) or any(rule.search(stripped) for rule in TOOL_RULES)):
        raise DiagnosticRefused('command_not_read_only')
    if REDIRECT.search(stripped.replace('2>&1', '')):
        raise DiagnosticRefused('command_writes_a_file')
    return command


def delta_probe(support_ip, ssh):
    """Counters and firewall tables on both hosts, one pod probe, then the same tables again: only a delta tied to the probe counts."""
    private_ip(support_ip)
    snapshot = (('icmp', 'sudo nstat -az IcmpInDestUnreachs IcmpOutDestUnreachs IpOutNoRoutes'), ('iptables', 'sudo iptables-save -c'),
                ('iptables-legacy', 'sudo iptables-legacy-save -c'), ('arp', 'cat /proc/net/stat/arp_cache'))
    before = {role: {label: ssh(role, cmd) for label, cmd in snapshot} for role in ('control', 'support')}
    probe = ssh('control', in_pod("timeout 5 bash -c '</dev/tcp/%s/5433'; echo rc=$?" % support_ip))
    after = {role: {label: ssh(role, cmd) for label, cmd in snapshot} for role in ('control', 'support')}
    return {'probe': probe, 'before': before, 'after': after}


def series(support_ip, ssh, *, count=SERIES_COUNT, interval=SERIES_SECONDS, clock=None, sleep=time.sleep):
    """One row a minute: host and pod TCP to the IP, and the neighbour entry in both namespaces."""
    private_ip(support_ip)
    clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
    rows = []
    for index in range(count):
        rows.append({'time': clock().strftime('%Y-%m-%dT%H:%M:%SZ'), 'index': index,
                     'host_tcp_5433': ssh('control', tcp(support_ip, 5433)),
                     'pod_tcp_5433': ssh('control', in_pod("timeout 5 bash -c '</dev/tcp/%s/5433'; echo rc=$?" % support_ip)),
                     'neigh_host': ssh('control', 'ip -4 neigh show to %s' % support_ip),
                     'neigh_pod': ssh('control', in_pod('ip -4 neigh show to %s' % support_ip))})
        if index + 1 < count:
            sleep(interval)
    return rows


def make_ssh(hosts, key_path, known_hosts, workload=False):
    """`ssh(role, command)` using the Kit's own options: ubuntu, key only, ed25519, a private known-hosts file.

    `workload=True` (the pod read): the END of a long output is kept, not its start, and secrets are masked by value (`mask_workload`) instead of deleting every line that
    contains a word like token."""
    def ssh(role, command):
        assert_read_only(command)
        options = ['-i', str(key_path), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known_hosts),
                   '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'ConnectTimeout=15']
        result = subprocess.run(['ssh'] + options + ['ubuntu@' + hosts[role], command], capture_output=True, timeout=120)
        text = (result.stdout + (b'\n[stderr]\n' + result.stderr if result.stderr else b'')).decode('utf-8', 'replace')
        if workload:
            return 'rc=%d\n%s' % (result.returncode, mask_workload(text[-MAX_WORKLOAD_OUTPUT:]))
        return 'rc=%d\n%s' % (result.returncode, scrub(text[:MAX_OUTPUT]))
    return ssh


def pin_hosts(hosts, fingerprints, workdir):
    """Scan each host's ed25519 key and accept it only if its fingerprint is the one the hosts stage authenticated."""
    known = Path(workdir) / 'known_hosts'
    lines = []
    for role, ip in hosts.items():
        scan = subprocess.run(['ssh-keyscan', '-t', 'ed25519', '-T', '15', ip], capture_output=True, timeout=60).stdout.decode()
        candidate = Path(workdir) / (role + '.pub')
        candidate.write_text(scan)
        shown = subprocess.run(['ssh-keygen', '-lf', str(candidate), '-E', 'sha256'], capture_output=True).stdout.decode()
        if not scan.strip() or not any(fp in shown for fp in fingerprints):
            raise DiagnosticRefused('host_key_does_not_match_the_authenticated_fingerprint')
        lines.append(scan.strip())
    known.write_text('\n'.join(lines) + '\n')
    return known


def run(checkpoint, hosts, name, ssh, *, count=SERIES_COUNT, interval=SERIES_SECONDS, clock=None, sleep=time.sleep, target=None):
    result = {'checkpoint': checkpoint, 'started': (clock or (lambda: dt.datetime.now(dt.timezone.utc)))().strftime('%Y-%m-%dT%H:%M:%SZ'),
              'commands': {}}
    if checkpoint == 'workload':
        for label, role, command in workload_items(**(target or {})):
            try:
                result['commands'][label] = ssh(role, command)
            except Exception as error:      # one unreadable table must not cost the others; it is reported as not collected
                result['commands'][label] = None
                result.setdefault('collection_errors', {})[label] = type(error).__name__
        result['ended'] = (clock or (lambda: dt.datetime.now(dt.timezone.utc)))().strftime('%Y-%m-%dT%H:%M:%SZ')
        return result
    for label, role, command in commands(checkpoint, hosts['control'], hosts['support'], name):
        try:
            result['commands'][label] = ssh(role, command)
        except Exception as error:      # one unreadable table must not cost the others; it is reported as not collected
            result['commands'][label] = None
            result.setdefault('collection_errors', {})[label] = type(error).__name__
    if checkpoint == 'routing':
        result['ended'] = (clock or (lambda: dt.datetime.now(dt.timezone.utc)))().strftime('%Y-%m-%dT%H:%M:%SZ')
        result['binding'] = routing_binding(result, name)
        return result
    result['delta_probe'] = delta_probe(hosts['support'], ssh)
    result['ended'] = (clock or (lambda: dt.datetime.now(dt.timezone.utc)))().strftime('%Y-%m-%dT%H:%M:%SZ')
    try:
        result['binding'] = binding_evidence(result, hosts, name)
    except Exception:                       # the binding is extra evidence: its failure must not cost the raw tables
        result['binding'] = {'schema': 1, 'error': 'binding_failed'}
    if checkpoint == 'platform':
        result['series'] = series(hosts['support'], ssh, count=count, interval=interval, clock=clock, sleep=sleep)
    return result


ERRNO_NAMES = (('Connection refused', 'ECONNREFUSED'), ('timed out', 'ETIMEDOUT'), ('No route to host', 'EHOSTUNREACH'),
               ('Network is unreachable', 'ENETUNREACH'), ('Connection reset', 'ECONNRESET'), ('Permission denied', 'EACCES'))
SWEEP_FIELDS = ('candidates', 'examined_cap', 'host_network', 'inspect_failed', 'executed', 'connected', 'connect_failed', 'exec_failed', 'truncated')


def parse_tcp(text):
    """What one TCP probe printed: the ssh and probe exit codes and, when bash named one, the errno. Evidence only, never a cause."""
    text = text or ''
    codes = [int(n) for n in re.findall(r'(?m)^rc=(\d+)\s*$', text)]
    errno = next((name for needle, name in ERRNO_NAMES if needle in text), None)
    probe = codes[-1] if len(codes) > 1 else None
    if probe == 124 and not errno:
        errno = 'ETIMEDOUT'                                                   # `timeout 5` expired
    message = next((line.strip() for line in text.splitlines() if 'connect' in line.lower() and 'rc=' not in line), None)
    return {'ssh_rc': codes[0] if codes else None, 'probe_rc': probe, 'errno': errno, 'message': (message or '')[:160] or None}


def parse_sweep(text):
    """The sweep's own counts as numbers: candidates, host-network skips, inspection failures, namespace entry failures, truncation."""
    for line in (text or '').splitlines():
        if line.startswith('sweep candidates='):
            fields = dict(item.split('=', 1) for item in line.split()[1:] if '=' in item)
            return {k: (fields.get(k) if k == 'truncated' else int(fields[k])) for k in SWEEP_FIELDS if k in fields and (k == 'truncated' or fields[k].isdigit())}
    return None


SERVICE_STATES = ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading', 'maintenance', 'unknown')


def _marker(lines, name):
    """(index, integer) of the first `<name>=<int>` line, or (None, None)."""
    for index, line in enumerate(lines):
        match = re.fullmatch(name + r'=(\d{1,3})', line.strip())
        if match:
            return index, int(match.group(1))
    return None, None


def parse_listener(text, port=5433):
    """The support host's PostgreSQL listener and service state from the `support-listener` command, parsed exactly.

    `ss -ltnH` prints `LISTEN <recv-q> <send-q> <local address:port> <peer address:port> [process]`. The listener is `absent` only when ss
    ran (its own exit status marker is 0) and printed nothing; a non-zero status is `command_failed`; a line that is not an `ss` row, or a
    missing marker, is `unparseable`. The service state is the exact word `systemctl is-active` printed after the `local-rc` marker
    (`inactive` is not `active`), and an unrecognised word is `unparseable`. Nothing is concluded from the state."""
    text = text or ''
    stdout, _, stderr = text.partition('\n[stderr]\n')
    lines = stdout.splitlines()
    ssh_rc = int(lines[0][3:]) if lines and re.fullmatch(r'rc=\d{1,3}', lines[0].strip()) else None
    ss_at, ss_rc = _marker(lines, 'ss-rc')
    local_at, local_rc = _marker(lines, 'local-rc')
    svc_at, svc_rc = _marker(lines, 'svc-rc')
    listener = {'status': 'unparseable', 'entries': [], 'ss_rc': ss_rc}
    if ss_at is not None:
        rows = [l for l in lines[1 if ssh_rc is not None else 0:ss_at] if l.strip()]
        entries, bad = [], 0
        for row in rows:
            fields = row.split()
            local = fields[3] if len(fields) >= 5 and fields[0] == 'LISTEN' else None
            match = re.fullmatch(r'(.+):(\d{1,5})', local) if local else None
            if match and int(match.group(2)) == port:
                entries.append({'address': match.group(1), 'port': port})
            else:
                bad += 1
        if ss_rc != 0:
            listener['status'] = 'command_failed'
        elif bad:
            listener['status'] = 'unparseable'
        else:
            listener['status'] = 'listening' if entries else 'absent'
        listener['entries'] = entries[:8]
        listener['unparsed_rows'] = bad
    service = {'state': 'unparseable', 'rc': svc_rc, 'consistent_with_rc': None}
    if local_at is not None and svc_at is not None and svc_at > local_at:
        words = [l.strip() for l in lines[local_at + 1:svc_at] if l.strip()]
        if len(words) == 1 and words[0] in SERVICE_STATES:
            service['state'] = words[0]
            service['consistent_with_rc'] = (words[0] == 'active') == (svc_rc == 0)
    return {'ssh_rc': ssh_rc, 'listener': listener, 'local_connect': {'rc': local_rc}, 'service': service,
            'stderr_present': bool(stderr.strip()), 'stderr_first_line': stderr.strip().splitlines()[0][:160] if stderr.strip() else None}


def binding_evidence(result, hosts, name):
    """The database name, the address it resolved to, and the support host from this chain's inventory, side by side, with the TCP,
    listener, route and neighbour evidence the reviewed read-only diagnostic collected. Nothing here says why a probe failed."""
    commands = result['commands']
    resolved = sorted(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', commands.get('control-getent-host', ''))))
    support = hosts['support']
    listener = commands.get('support-listener', '')
    first = lambda label: next((l.strip() for l in commands.get(label, '').splitlines() if l.strip() and not l.startswith('rc=')), None)
    return {'schema': 1, 'checkpoint': result['checkpoint'], 'started': result['started'], 'ended': result.get('ended'),
            'database_name': name, 'support_host_ip_from_inventory': support, 'resolved_ips': resolved,
            'dns_answered': bool(resolved), 'resolves_to_support_host': resolved == [support],
            'resolved_ips_other_than_support_host': [ip for ip in resolved if ip != support],
            'tcp_5433': {'host': parse_tcp(commands.get('control-host-tcp-5433')), 'pod': parse_tcp(commands.get('control-pod-tcp-5433'))},
            'support_listener': parse_listener(listener),
            'route_from_pod': first('control-route-pod'), 'neighbour_from_host': first('control-neigh-host'), 'neighbour_from_pod': first('control-neigh-pod'),
            'sweep': parse_sweep(commands.get('control-pod-sweep-tcp-5433')),
            'collected': sorted(k for k, v in commands.items() if isinstance(v, str) and v.strip()),
            'not_collected': sorted(k for k, v in commands.items() if not (isinstance(v, str) and v.strip())),
            'note': 'Evidence only: no cause is inferred from an exit code or an errno.'}


def routing_binding(result, name):
    """Per-host hop evidence from the routing tables, the pod-to-service TCP results, and exactly what could not be collected."""
    import routing_findings
    commands = result['commands']
    domain = name.split('.', 1)[1] if '.' in name else name
    tables = {key: commands.get('routing-' + key) for key in routing_findings.TABLES}
    findings = routing_findings.correlate(tables, domain)
    probes = {label[len('routing-pod-tcp-'):]: text for label, text in commands.items() if label.startswith('routing-pod-tcp-')}
    resolved = {}
    for line in str(commands.get('routing-getent-hosts') or '').splitlines():
        parts = line.split()
        if len(parts) >= 2 and re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', parts[0]):
            resolved.setdefault(parts[1], []).append(parts[0])
    names = ['%s.%s' % (label, domain) for label in routing_findings.HOST_LABELS]
    findings.update(checkpoint='routing', started=result['started'], ended=result.get('ended'),
                    dns_from_control_host={host: resolved.get(host) or None for host in names},
                    pod_to_service_tcp=routing_findings.connectivity(probes),
                    pod_dns_resolution_tested=False,
                    collected=sorted(k for k, v in commands.items() if isinstance(v, str) and v.strip()),
                    not_collected=sorted(k for k, v in commands.items() if not (isinstance(v, str) and v.strip())),
                    collection_errors=dict(sorted(result.get('collection_errors', {}).items())))
    return findings


def render(result):
    out = ['# Network diagnostic, checkpoint %s, started %s' % (result['checkpoint'], result['started']), '']
    for label, text in result['commands'].items():
        out += ['## ' + label, (text or '[not collected]').rstrip(), '']
    if 'delta_probe' not in result:
        return '\n'.join(out) + '\n'
    probe = result['delta_probe']
    for step in ('before', 'probe', 'after'):
        out += ['## delta-probe ' + step]
        value = probe[step]
        out += [value.rstrip()] if isinstance(value, str) else ['%s/%s:\n%s' % (r, l, t.rstrip()) for r, d in value.items() for l, t in d.items()]
        out += ['']
    return '\n'.join(out) + '\n'


def main_host(inventory, role):
    """The private address of the Main cluster's first `<role>` host. Observation hosts and later Main replicas are never chosen, and
    an inventory with no such host is refused rather than falling back to another cluster."""
    rows = sorted((n, h) for n, h in inventory['hosts'].items() if re.search(r'-main-%s-\d+$' % role, n))
    if not rows:
        raise DiagnosticRefused('no_main_%s_host' % role)
    return rows[0][1]['private_ip']


def retain_inspection(output, environment, chain_id, first_attempt, work, store):
    """Retain the pod read under the first free `mosip/inspect/<n>` attempt from `first_attempt` on: a second inspection of the same attempt does not collide with the first
    (evidence is write-once). Returns the attempt used; refuses only when all 100 numbers are taken."""
    last = None
    for attempt in range(max(first_attempt, 1), 101):
        try:
            output.retain(environment, chain_id, 'mosip', 'inspect', attempt, work, ['workload-diagnostic.txt'], store=store)
            return attempt
        except Exception as error:         # an existing write-once object refuses the first write; try the next number
            last = error
    raise last if last else RuntimeError('no free inspection attempt')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--checkpoint', required=True, choices=CHECKPOINTS)
    parser.add_argument('--hosts-attempt', type=int, required=True)
    parser.add_argument('--capacity-attempt', type=int, required=True)
    parser.add_argument('--platform-attempt', type=int)
    parser.add_argument('--mosip-attempt', type=int)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--namespace')
    parser.add_argument('--job')
    parser.add_argument('--pod')
    parser.add_argument('--instance')
    parser.add_argument('--key-aliases', action='store_true')
    parser.add_argument('--hsm-label')
    args = parser.parse_args(argv)
    os.umask(0o077)
    import credential_redaction
    credential_redaction.configure_or_protected()
    import chain_authorization_dispatch as dispatch
    import chain_gate
    import chain_secret_store
    import chain_stage_interface
    import chain_stage_output
    import kit_environments as ke
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    phase = 'gate'
    try:
        config = ke.load()
        store = dispatch.authorization_store(args.environment, config)
        # `diagnostics` is a read-only action on an already-applied stage; the gate checks actor, commit, ownership and scope.
        stage = args.checkpoint
        # On a development continuation the chain's open authorization is the continuation's own, which the environment carries (None for every normal run). Without it the
        # gate refused the diagnostic on a continuation chain, so the routing evidence was never retained after a failed journey.
        chain_gate.authorize(args.environment, args.chain_id, 'verify', 'inspect', actions=actions, config=config, store=store,
                             continuation=chain_gate.continuation_from_environment(store, args.environment))
        phase = 'inputs'
        inventory = json.loads(chain_stage_output.read(args.environment, args.chain_id, 'capacity', 'deploy', args.capacity_attempt,
                                                       'foundation-inventory.json', store=store))
        handoff = json.loads(chain_stage_output.read(args.environment, args.chain_id, 'hosts', 'deploy', args.hosts_attempt,
                                                     'host-handoff.json', store=store))
        hosts = {'control': main_host(inventory, 'control'), 'support': main_host(inventory, 'support')}
        name = 'postgres.' + handoff['domain']
        fingerprints = [fp.split(':', 1)[1] for fp in handoff['authenticated_host_fingerprints'].values()]
        import chain_state_store
        state = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment,
                                                  args.chain_id, storage_protection_verifier=store.storage_protection_verifier).read()[0]
        secrets = chain_secret_store.ChainSecretStore(store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment,
                                                      state['deployment_generation'], storage_protection_verifier=store.storage_protection_verifier)
        phase = 'ssh'
        with tempfile.TemporaryDirectory(prefix='net-diagnostic-') as directory:
            os.chmod(directory, 0o700)
            key = Path(directory) / 'id'
            key.write_bytes(secrets.read('ssh-private-key')[0])
            key.chmod(0o600)
            known = pin_hosts(hosts, fingerprints, directory)
            target = workload_target(args.namespace, args.job, args.pod, args.instance, args.key_aliases, args.hsm_label) if args.checkpoint == 'workload' else None
            result = run(args.checkpoint, hosts, name, make_ssh(hosts, key, known, workload=bool(target)),
                         target=dict(zip(('namespace', 'job', 'pod', 'instance', 'key_aliases', 'hsm_label'), target)) if target else None)
        phase = 'retain'
        args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
        import diag_safety
        if stage == 'workload':
            text = render(result)
            (args.work / 'workload-diagnostic.txt').write_text(text)
            print(public_text(text))            # the job log is how the operator reads it; the masked full text is retained below
            used = retain_inspection(chain_stage_output, args.environment, args.chain_id, args.mosip_attempt or 1, args.work, store)
            print(json.dumps({'checkpoint': 'workload', 'collected': len(result['commands']) - len(result.get('collection_errors', {})),
                              'not_collected': len(result.get('collection_errors', {})), 'retained_as': 'mosip/inspect/%d' % used}))
            return
        if stage == 'routing':
            (args.work / 'routing-tables.txt').write_text(render(result))
            (args.work / 'routing-findings.json').write_bytes(diag_safety.cap_json(result['binding']))
            # The deploy chain writes this once (its own chain id). A diagnostic after a standalone verify runs on a chain that may already hold one, and retained objects are create-only, so
            # it asks (KIT_EVIDENCE_PER_RUN) for its own run's part of the key.
            per_run = os.environ.get('KIT_EVIDENCE_PER_RUN') == 'true'
            extra = {'run': chain_stage_interface.run_label()} if per_run else {}
            chain_stage_output.retain(args.environment, args.chain_id, 'vpn-journey', 'net-diagnostics', 1, args.work,
                                      ['routing-tables.txt', 'routing-findings.json'], store=store, **extra)
            print(json.dumps({'checkpoint': 'routing', 'collected': len(result['binding']['collected']),
                              'not_collected': len(result['binding']['not_collected'])}))
            return
        (args.work / 'net-diagnostic.txt').write_text(render(result))
        (args.work / 'net-series.json').write_text(json.dumps(result.get('series', []), indent=1) + '\n')
        (args.work / 'net-binding.json').write_bytes(diag_safety.cap_json(result['binding']))
        attempt = {'hosts': args.hosts_attempt, 'platform': args.platform_attempt or 1, 'mosip': args.mosip_attempt or 1}[stage]
        # The MOSIP apply's own failure diagnostics already use stage `mosip`, action `diagnostics` (written once per attempt).
        action = 'net-diagnostics' if stage == 'mosip' else 'diagnostics'
        chain_stage_output.retain(args.environment, args.chain_id, stage, action, attempt, args.work,
                                  ['net-diagnostic.txt', 'net-series.json', 'net-binding.json'], store=store)
    except Exception as error:
        # Diagnostics must never stop the chain: report the phase and the error type, retain nothing partial.
        print('Network diagnostic did not complete at %s (%s)' % (phase, type(error).__name__))
        raise SystemExit(1)
    print(json.dumps({'checkpoint': args.checkpoint, 'commands': len(result['commands']), 'series_rows': len(result.get('series', []))}))


if __name__ == '__main__':
    main()
