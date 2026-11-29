#!/usr/bin/env python3
"""Read-only PostgreSQL readiness check, run through the cluster pod network before the MOSIP apply.

The masterdata loader and the IDA releases reach PostgreSQL from Pods, so the check runs from a Pod too: it
`kubectl exec`s a short probe in one existing, ready, non-host-network Pod. Nothing is created, changed or deleted, there
is no retry and every network step has a 5 second limit. It reports separately whether DNS, TCP reachability or PostgreSQL
readiness (the server answers the protocol's SSLRequest with S or N, which needs no credential) failed, and records the
resolved address and the route and neighbour state the Pod can read, so a failure can be placed afterwards. The listener
state on the support host itself is not readable from the cluster path; it is recorded only if the Pod can see it.
"""
import argparse
import configparser
import json
import os
from pathlib import Path
import re
import subprocess
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

MAX_CANDIDATES = 6
LAYERS = ('dns', 'tcp', 'postgres')
HOST = re.compile(r'[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z')

PROBE = r'''
host="$1"; port="$2"
echo "probe_host=$host"
# What this probe actually runs as and with, read without changing anything, so a failure can be attributed to the probe's own context.
echo "probe_uid=$(id -u 2>/dev/null || echo unknown)"
echo "tmp_writable=$([ -w /tmp ] && echo yes || echo no)"
echo "tools=$(for t in python3 bash nc getent ip; do command -v $t >/dev/null 2>&1 && printf '%s,' $t; done)"
addr=""
case "$host" in
  ""|*[!0-9.]*)
    if command -v getent >/dev/null 2>&1; then
      addr=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1{print $1}'); echo "dns_tool=getent"
    elif command -v python3 >/dev/null 2>&1; then
      addr=$(python3 -c 'import socket,sys;print(socket.gethostbyname(sys.argv[1]))' "$host" 2>/dev/null); echo "dns_tool=python3"
    fi
    if [ -n "$addr" ]; then echo "dns=ok"; elif command -v getent >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; then echo "dns=fail"; else echo "dns=unavailable"; fi;;
  *) addr="$host"; echo "dns=literal";;
esac
echo "addr=$addr"
[ -n "$addr" ] || exit 0
ip route get "$addr" 2>&1 | head -2 | sed 's/^/net_route=/'
grep -F "$addr " /proc/net/arp 2>/dev/null | head -2 | sed 's/^/net_arp=/'
if command -v python3 >/dev/null 2>&1; then
echo "tcp_tool=python3"
# The program is passed as an argument, not as a here-document: some shells keep a here-document in a temporary file, which a read-only
# root filesystem cannot provide.
code='import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)
except OSError as e:
    print("tcp=fail errno=%s %s" % (e.errno, e.strerror)); sys.exit(0)
print("tcp=ok")
try:
    s.settimeout(5); s.sendall(bytes([0, 0, 0, 8, 4, 210, 22, 47])); r = s.recv(1)
    print("pg=ready" if r in (b"S", b"N") else "pg=not_ready reply=%r" % (r,))
except OSError as e:
    print("pg=not_ready errno=%s %s" % (e.errno, e.strerror))'
python3 -c "$code" "$addr" "$port"
elif command -v bash >/dev/null 2>&1; then
echo "tcp_tool=bash"
# The error text is kept in a variable, never in a file: a pod with a read-only root filesystem cannot write one, and a probe that
# cannot write its own error file would report a listening port as `tcp=fail` with no reason.
err=$(bash -c 'exec 3<>/dev/tcp/$0/$1' "$addr" "$port" 2>&1) && echo "tcp=ok" || { echo "tcp=fail $(printf %s "$err" | head -c 160)"; exit 0; }
bash -c 'exec 3<>/dev/tcp/$0/$1; printf "\000\000\000\010\004\322\026\057" >&3; read -r -n1 -t5 c <&3; case "$c" in S|N) echo pg=ready;; *) echo pg=not_ready;; esac' "$addr" "$port" 2>/dev/null || echo "pg=not_ready"
elif command -v nc >/dev/null 2>&1; then
echo "tcp_tool=nc"
if nc -z -w5 "$addr" "$port" >/dev/null 2>&1; then
  echo "tcp=ok"
  # Ask the server the same protocol question the other tools ask. No answer is `unverified`, never `ready`: reachability alone is not readiness.
  reply=$(printf '\000\000\000\010\004\322\026\057' | nc -w5 "$addr" "$port" 2>/dev/null | head -c1)
  case "$reply" in S|N) echo "pg=ready";; *) echo "pg=unverified";; esac
else echo "tcp=fail"; fi
else
echo "tcp=unavailable"
fi
'''


FRESHNESS_SERVICE = 'kit_freshness'   # equals reference_template.FRESHNESS (a test pins it)
PG_PORT = '5433'   # the support host's PostgreSQL 15 cluster (foundation_support.py)


def read_target(review_path, stage='mosip', environment=None, domain_of=None):
    """Host and port the MOSIP workloads use for PostgreSQL; a password is never read out.

    A reference review binds a service file whose freshness service names the host and port. A selection review has no
    bootstrap section; its workloads use `postgres.<environment domain>` on the support host's port 5433."""
    from reference_runtime import read_bound
    review = json.loads(Path(review_path).read_bytes())
    stage_review = review.get('stages', {}).get(stage, {})
    postgres = stage_review.get('bootstrap', {}).get('postgres')
    if postgres:
        bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in stage_review.get('bound_files', [])}
        service = postgres.get('service_file')
        if not isinstance(service, dict) or (str(Path(service['path']).absolute()), service['sha256']) not in bound:
            raise ValueError('The reviewed PostgreSQL service file is not bound by the stage review')
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(read_bound(service['path'], service['sha256']).decode())
        # The hosts-stage review names the freshness service; the MOSIP-stage review does not, yet binds the same service file, which always carries it.
        name = postgres.get('freshness_service', FRESHNESS_SERVICE)
        if name not in parser:
            raise ValueError('The reviewed PostgreSQL service file has no %s section' % name)
        section = parser[name]
        host, port = section['host'], section['port']
    else:
        environment = environment or review.get('environment')
        if domain_of is None:
            import kit_machines
            domain_of = lambda name: kit_machines.environment(name)['domain']
        host, port = 'postgres.' + domain_of(environment), PG_PORT
    if not HOST.fullmatch(host) or not re.fullmatch(r'[0-9]{1,5}', port):
        raise ValueError('Reviewed PostgreSQL address is not a plain host and port')
    return host, port


def parse(output):
    """Turn probe output into a field map; later lines of the same key keep the first value."""
    fields, extra = {}, []
    for line in output.splitlines():
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[a-z_]+', key):
            continue
        if key.startswith('net_'):
            extra.append(line[:200])
        else:
            fields.setdefault(key, value.strip())
    fields['net'] = extra[:4]
    return fields


def inconclusive(fields):
    """True when the probe reported `tcp=fail` with no reason at all."""
    tcp = fields.get('tcp', '')
    return tcp.startswith('fail') and not tcp[4:].strip()


def classify(fields):
    """Name the failing layer, or None when DNS, TCP and PostgreSQL readiness all passed."""
    dns = fields.get('dns', '')
    if dns not in ('ok', 'literal'):
        return 'dns' if dns == 'fail' else 'probe_unavailable'
    tcp = fields.get('tcp', '')
    if not tcp.startswith('ok'):
        # A failure that names no reason (no errno, no shell message) cannot be told from a probe that could not run its own connection, so it
        # is inconclusive: the next pod is tried, and if none is conclusive the check still fails closed as `probe_unavailable`.
        return 'tcp' if tcp.startswith('fail') and not inconclusive(fields) else 'probe_unavailable'
    pg = fields.get('pg', '')
    if pg.startswith('ready'):
        return None
    # TCP connected but no PostgreSQL protocol reply was obtained (a tool that cannot ask, or nothing answered): reachability is not readiness.
    return 'postgres_unverified' if pg in ('', 'unknown', 'unverified') else 'postgres'


def candidates(pods_json, host_network=False):
    """Ready, running Pods outside Jobs, in a stable order: pod-network Pods by default, host-network Pods on request.

    Pods carrying an Istio sidecar are tried last, so the probe does not pass through the mesh unless nothing else is left."""
    rows = []
    for pod in pods_json.get('items', []):
        meta, spec, status = pod.get('metadata', {}), pod.get('spec', {}), pod.get('status', {})
        statuses = status.get('containerStatuses') or []
        if (status.get('phase') != 'Running' or bool(spec.get('hostNetwork')) != host_network or not statuses or
                not all(c.get('ready') for c in statuses) or not spec.get('containers') or
                any(o.get('kind') == 'Job' for o in meta.get('ownerReferences', []))):
            continue
        meshed = ('sidecar.istio.io/status' in (meta.get('annotations') or {}) or
                  any(c.get('name') == 'istio-proxy' for c in spec['containers']))
        rows.append((meshed, meta['namespace'], meta['name'], spec['containers'][0]['name']))
    return [row[1:] for row in sorted(rows)[:MAX_CANDIDATES]]


def _probe(run, base, host, port, pods):
    """Run the probe in each Pod in turn until one gives a conclusive answer; return (fields, layer, pod, tried).

    `tried` keeps every candidate's result, in order, with the probe's own context (uid, tools, writability), whatever decided the outcome.
    A probe whose `kubectl exec` exited non-zero is never read as an answer, even if its output looks like a pass: the output of a
    process that was killed, timed out, or lost its connection part-way is partial, and a partial pass is not a pass."""
    import diag_safety
    tried, weak = [], None
    for namespace, name, container in pods:
        result = run(base + ['exec', '-n', namespace, name, '-c', container, '--', 'sh', '-c', PROBE, 'sh', host, port], 60)
        fields = parse(result.stdout or '')
        exec_failed = result.returncode != 0
        layer = 'probe_exec_failed' if exec_failed else classify(fields)
        stderr = (getattr(result, 'stderr', '') or '').strip().splitlines()
        tried.append({'pod': namespace + '/' + name, 'container': container, 'layer': layer, 'returncode': result.returncode, 'exec_failed': exec_failed,
                      'tcp_tool': fields.get('tcp_tool'), 'tcp': (fields.get('tcp') or None) and fields['tcp'][:60], 'pg': (fields.get('pg') or None) and fields['pg'][:60],
                      'dns': fields.get('dns'), 'inconclusive': exec_failed or inconclusive(fields),
                      'probe_uid': fields.get('probe_uid'), 'tmp_writable': fields.get('tmp_writable'), 'tools': [t for t in (fields.get('tools') or '').split(',') if t],
                      'stderr_first_line': diag_safety.redact(stderr[0])[:160] if stderr else None})
        if exec_failed:
            continue                                                              # partial output of a failed exec decides nothing
        if layer == 'postgres_unverified':
            weak = weak or (fields, layer, namespace + '/' + name)            # TCP only; another pod may be able to ask the protocol question
            continue
        if layer != 'probe_unavailable' and (fields.get('dns') or fields.get('tcp')):
            return fields, layer, namespace + '/' + name, tried
    if weak:
        return weak[0], weak[1], weak[2], tried
    return None, 'probe_unavailable', None, tried


def check(host, port, *, kubectl, kubeconfig, run=None):
    """Run the probe through the pod network. Returns the retained result; never raises for a failed layer.

    When the pod-network probe cannot reach PostgreSQL, the same probe also runs once from the node network (an existing
    host-network Pod), so a failure can be told apart: both fail means the support host or its listener; only the pod
    network fails means pod egress. That second probe is evidence only and never changes the verdict."""
    run = run or (lambda argv, timeout: subprocess.run(argv, capture_output=True, text=True, timeout=timeout))
    base = [kubectl, '--kubeconfig=' + str(kubeconfig), '--request-timeout=30s']
    listing = run(base + ['get', 'pods', '-A', '-o', 'json'], 60)
    if listing.returncode:
        return {'passed': False, 'layer': 'cluster_api', 'host': host, 'port': port, 'resolved_address': None, 'probe': 'pod list failed'}
    pods_json = json.loads(listing.stdout)
    fields, layer, pod, tried = _probe(run, base, host, port, candidates(pods_json))
    if fields is None:
        unavailable = {'passed': False, 'layer': 'probe_unavailable', 'host': host, 'port': port, 'resolved_address': None, 'candidates_tried': tried}
        if any(t.get('inconclusive') for t in tried):
            unavailable['exec_failures'] = sum(1 for t in tried if t.get('exec_failed'))
            # Every pod that could run the probe reported a reasonless failure. Still failing closed, but the node-network probe is run as
            # evidence (it never changes the verdict), and the record says why the pod probes were inconclusive.
            unavailable['inconclusive_pod_probes'] = sum(1 for t in tried if t.get('inconclusive'))
            node_fields, node_layer, node_pod, node_tried = _probe(run, base, host, port, candidates(pods_json, host_network=True))
            unavailable['node_network_probe'] = (
                {'layer': node_layer, 'passed': node_layer is None, 'tcp': node_fields.get('tcp'), 'postgres': node_fields.get('pg'),
                 'probe_pod': node_pod, 'candidates_tried': node_tried} if node_fields is not None else
                {'layer': 'probe_unavailable', 'passed': False, 'candidates_tried': node_tried})
        return unavailable
    context = {'uid': fields.get('probe_uid'), 'tmp_writable': fields.get('tmp_writable'), 'tools': [t for t in (fields.get('tools') or '').split(',') if t],
               'tcp_tool': fields.get('tcp_tool')}
    earlier = [t for t in tried if t['pod'] != pod and t['layer'] is not None]
    result = {'passed': layer is None, 'layer': layer, 'host': host, 'port': port,
              # A pass in one pod does not erase what an earlier pod reported: every candidate stays in `candidates_tried`, and the ones that
              # were not conclusive are repeated here by name.
              'selected_pod': pod, 'earlier_not_conclusive': earlier,
              'scope': 'one pod (%s) received the PostgreSQL protocol reply; this is not authentication, a query, or workload-wide connectivity' % pod,
              # What a pass establishes, stated so the name of the gate is not read as more: a TCP connection and a PostgreSQL protocol reply
              # (SSLRequest answered S or N). Not authentication, not a query, not that any database exists.
              'verified': {'tcp_connect': (fields.get('tcp') or '').startswith('ok'), 'postgres_protocol_reply': (fields.get('pg') or '').startswith('ready'),
                           'authentication': False, 'query': False}, 'probe_context': context,
              'resolved_address': fields.get('addr') or None, 'dns': fields.get('dns'), 'tcp': fields.get('tcp'),
              'postgres': fields.get('pg'), 'route_and_neighbour_state': fields['net'],
              'probe_pod': pod, 'candidates_tried': tried}
    if layer in ('tcp', 'postgres', 'postgres_unverified'):
        # A host-network Pod resolves with the node's DNS, which does not know the cluster-only name, so it is given the
        # address the pod network already resolved; this isolates the network path from name resolution.
        node_fields, node_layer, node_pod, node_tried = _probe(
            run, base, fields.get('addr') or host, port, candidates(pods_json, host_network=True))
        result['node_network_probe'] = (
            {'layer': node_layer, 'passed': node_layer is None, 'tcp': node_fields.get('tcp'), 'postgres': node_fields.get('pg'),
             'probe_pod': node_pod, 'candidates_tried': node_tried} if node_fields is not None else
            {'layer': 'probe_unavailable', 'passed': False, 'candidates_tried': node_tried})
    return result


def main(argv=None):
    try:
        return _main(argv)
    except SystemExit:
        raise
    except BaseException as error:
        # A defect in this check must leave evidence the failure diagnostics collect, then fail closed.
        argv = list(sys.argv[1:] if argv is None else argv)
        log = argv[argv.index('--log') + 1] if '--log' in argv and argv.index('--log') + 1 < len(argv) else None
        message = 'PostgreSQL readiness check could not run: %s: %s' % (type(error).__name__, str(error)[:200])
        import public_facts                    # the retained log keeps the whole message; a public run log gets its known facts
        shown = '%s (%s)' % (type(error).__name__, public_facts.text(str(error)[:200]))          # the exception type is the Kit's own fact, never copied text
        print('PostgreSQL readiness check could not run: ' + shown, flush=True) if public_facts.required() else print(message, flush=True)
        if log:
            with open(log, 'a', encoding='utf-8') as stream:
                stream.write(message + '\n')
        raise SystemExit(1)


def _main(argv=None):
    import credential_redaction
    credential_redaction.configure_or_protected()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--attempt', type=int, required=True)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--stage', default='mosip')
    parser.add_argument('--log', type=Path, required=True, help='stage log the failure diagnostics collect')
    args = parser.parse_args(argv)
    os.umask(0o077)
    import chain_authorization_dispatch as dispatch
    import chain_stage_output
    import kit_environments as ke
    from reference_runtime import read_bound
    review = json.loads(args.review.read_bytes())
    kube = review['stages'][args.stage]['bootstrap']['kubernetes']
    kubectl, kubeconfig = kube['kubectl'], kube['kubeconfigs']['main']
    bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in review['stages'][args.stage]['bound_files']}
    for row in (kubectl, kubeconfig):
        if (str(Path(row['path']).absolute()), row['sha256']) not in bound:
            parser.error('The cluster tools are not bound by the stage review')
        read_bound(row['path'], row['sha256'], private=row is kubeconfig)
    host, port = read_target(args.review, args.stage, args.environment)
    result = check(host, port, kubectl=kubectl['path'], kubeconfig=Path(kubeconfig['path']).absolute())
    result.update(environment=args.environment, chain_id=args.chain_id, stage=args.stage, attempt=args.attempt)
    summary = ('PostgreSQL readiness %s (verifies tcp connect and a PostgreSQL protocol reply only): layer=%s host=%s port=%s resolved=%s dns=%s tcp=%s postgres=%s' % (
        'passed' if result['passed'] else 'failed', result['layer'] or 'none', host, port, result.get('resolved_address'),
        result.get('dns'), result.get('tcp'), result.get('postgres')))
    context = result.get('probe_context') or {}
    summary += ' probe_uid=%s tmp_writable=%s tools=%s' % (context.get('uid'), context.get('tmp_writable'), ','.join(context.get('tools') or []) or '-')
    tried = result.get('candidates_tried') or []
    summary += ' pods_tried=%d not_conclusive=%d selected=%s' % (len(tried), sum(1 for t in tried if t.get('layer') not in (None,) and t['pod'] != result.get('selected_pod')),
                                                                 result.get('selected_pod') or '-')
    if result['passed']:
        summary += ' scope=one_pod_protocol_reply_only'
    node = result.get('node_network_probe')
    if node:
        summary += ' node_network=%s' % ('passed' if node['passed'] else 'failed:' + str(node['layer']))
    print(summary, flush=True)
    with args.log.open('a', encoding='utf-8') as stream:
        stream.write(summary + '\n')
        for line in result.get('route_and_neighbour_state', []):
            stream.write(line + '\n')
    work = args.log.parent / 'postgres-readiness'
    work.mkdir(mode=0o700, exist_ok=True)
    (work / 'postgres-readiness.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    store = dispatch.authorization_store(args.environment, ke.load())
    chain_stage_output.retain(args.environment, args.chain_id, args.stage, 'preflight', args.attempt, work,
                              ['postgres-readiness.json'], store=store)
    if not result['passed']:
        parser.error('PostgreSQL readiness failed at ' + str(result['layer']))


if __name__ == '__main__':
    main()
