#!/usr/bin/env python3
"""Correlate the read-only routing tables into per-host evidence: front NGINX, Istio Gateway, VirtualService, Service, Endpoints.

Input is the text of fixed, read-only `kubectl get` and `grep` commands (see net_diagnostic.ROUTING_COMMANDS). Output names only:
hosts, namespaces, object names, ports and pod names, never a spec, an annotation, an environment value or a page body. For each
public host it says which hop was seen and which was not. It states what the tables show and never a cause. A table that could
not be read is reported as such and the hosts that depend on it are `unknown`, never `absent`.
"""
import json
import re

HOST_LABELS = ('api', 'prereg', 'pmp', 'admin', 'iam', 'esignet', 'minio', 'postgres')
KUBERNETES_NAME = re.compile(r'^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$')
HOST_NAME = re.compile(r'^(\*|(\*\.)?[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)$')
MAX_ROWS = 400                    # the command's own `head` cap; a table that reaches it is reported as truncated
MAX_LIST = 24
TABLES = ('gateways', 'virtualservices', 'services', 'endpoints', 'ingress-pods', 'nginx-front')


def split_output(text):
    """(return code, body) of one retained command output (`rc=N` first line, then stdout, then an optional [stderr] block)."""
    lines = str(text or '').split('\n')
    code = None
    if lines and lines[0].startswith('rc='):
        try:
            code = int(lines[0][3:].strip())
        except ValueError:
            code = None
        lines = lines[1:]
    body = []
    for line in lines:
        if line.strip() == '[stderr]':
            break
        body.append(line)
    return code, [line for line in body if line.strip()]


def _list(value):
    """A jsonpath array prints as JSON (`["a","b"]`) and an empty one as nothing or `[]`; both give a clean list of safe strings."""
    value = (value or '').strip()
    if not value:
        return []
    try:
        parsed = json.loads(value)
    except ValueError:
        parsed = value.replace('[', ' ').replace(']', ' ').replace('"', ' ').replace(',', ' ').split()
    if isinstance(parsed, str):
        parsed = [parsed]
    out = []
    for item in parsed if isinstance(parsed, list) else []:
        if isinstance(item, list):
            out += [x for x in item if isinstance(x, str)]
        elif isinstance(item, str):
            out.append(item)
    return [x for x in out if HOST_NAME.match(x)][:MAX_LIST]


def _rows(body, fields):
    rows = []
    for line in body:
        parts = line.split('|')
        if len(parts) != fields:
            continue
        rows.append([p.strip() for p in parts])
    return rows


def parse_tables(outputs):
    """Structured tables plus a per-table status: ok, failed, empty or truncated. Nothing is guessed for a failed table."""
    tables, status = {}, {}
    for name in TABLES:
        code, body = split_output(outputs.get(name))
        if outputs.get(name) is None:
            status[name], tables[name] = 'not_collected', None
            continue
        if code not in (0, None):
            status[name], tables[name] = 'failed', None
            continue
        status[name] = 'ok' if body else 'empty'
        if len(body) >= MAX_ROWS:
            status[name] = 'truncated'
        tables[name] = body
    return tables, status


def _service_key(destination, default_namespace):
    """`svc`, `svc.ns` or `svc.ns.svc.cluster.local` -> (namespace, service), or None for anything else."""
    parts = destination.split('.')
    if not parts or not KUBERNETES_NAME.match(parts[0]):
        return None
    if len(parts) == 1:
        return (default_namespace, parts[0])
    if len(parts) >= 2 and KUBERNETES_NAME.match(parts[1]) and (len(parts) == 2 or parts[2:4] == ['svc', 'cluster']):
        return (parts[1], parts[0])
    return None


def _covers(pattern, host):
    return pattern == '*' or pattern == host or (pattern.startswith('*.') and host.endswith(pattern[1:]) and host != pattern[2:])


def correlate(outputs, domain):
    """Per host: the hops seen and the first hop not seen. `outputs` maps table name to the retained command text."""
    tables, status = parse_tables(outputs)
    gateways = [(r[0], r[1], _list(r[3])) for r in _rows(tables['gateways'] or [], 4)]
    virtual = [(r[0], r[1], _list(r[2]), _list(r[3]), _list(r[4])) for r in _rows(tables['virtualservices'] or [], 5)]
    services = {(r[0], r[1]): {'type': r[2], 'ports': _list(r[4])} for r in _rows(tables['services'] or [], 5)}
    endpoints = {(r[0], r[1]): {'ready': _list(r[2]), 'not_ready': _list(r[3])} for r in _rows(tables['endpoints'] or [], 4)}
    nginx_names = set()
    for line in tables['nginx-front'] or []:
        match = re.search(r'server_name\s+([^;]+);', line)
        if match:
            nginx_names.update(n for n in match.group(1).split() if HOST_NAME.match(n))
    hosts = {}
    for label in HOST_LABELS:
        host = label + '.' + domain
        row = {'front_nginx_names_host': None if tables['nginx-front'] is None else any(_covers(n, host) for n in nginx_names),
               'gateways': sorted({'%s/%s' % (ns, name) for ns, name, patterns in gateways if any(_covers(p, host) for p in patterns)})[:MAX_LIST],
               'virtual_services': [], 'destinations': []}
        for ns, name, vhosts, _, destinations in virtual:
            if not any(_covers(p, host) for p in vhosts):
                continue
            row['virtual_services'].append('%s/%s' % (ns, name))
            for destination in destinations:
                key = _service_key(destination, ns)
                if key is None:
                    continue
                present = None if tables['services'] is None else key in services
                ends = endpoints.get(key)
                row['destinations'].append({
                    'service': '%s/%s' % key, 'service_present': present,
                    'ready_endpoints': None if tables['endpoints'] is None else (len(ends['ready']) if ends else 0),
                    'not_ready_endpoints': None if tables['endpoints'] is None else (len(ends['not_ready']) if ends else 0)})
        row['virtual_services'] = sorted(set(row['virtual_services']))[:MAX_LIST]
        seen = {(d['service'], d['service_present'], d['ready_endpoints'], d['not_ready_endpoints']): d for d in row['destinations']}
        row['destinations'] = list(seen.values())[:MAX_LIST]
        row['first_hop_not_seen'] = _first_missing(row, status)
        hosts[host] = row
    return {'schema': 1, 'domain': domain, 'table_status': status, 'hosts': hosts,
            'ingress_pods': _ingress(tables['ingress-pods']),
            'note': 'Evidence only: a missing hop is a fact about these tables, not a diagnosis. A table that could not be read leaves '
                    'its hops unknown.'}


def _first_missing(row, status):
    """Walk the hops in request order. A hop whose table was not readable is `unknown`, never `absent`."""
    if row['front_nginx_names_host'] is False:
        return 'front_nginx_server_name'
    if status['gateways'] in ('failed', 'not_collected'):
        return 'unknown_gateway_table_unreadable'
    if not row['gateways']:
        return 'gateway_host'
    if status['virtualservices'] in ('failed', 'not_collected'):
        return 'unknown_virtualservice_table_unreadable'
    if not row['virtual_services']:
        return 'virtualservice_host'
    if not row['destinations']:
        return 'virtualservice_destination'
    if any(d['service_present'] is False for d in row['destinations']):
        return 'backend_service'
    if any(d['ready_endpoints'] is None for d in row['destinations']):
        return 'unknown_endpoints_table_unreadable'
    if all(d['ready_endpoints'] == 0 for d in row['destinations']):
        return 'ready_endpoints'
    return None


def _ingress(body):
    if body is None:
        return None
    out = []
    for r in _rows(body, 3):
        if KUBERNETES_NAME.match(r[0]):
            out.append({'pod': r[0], 'phase': r[1] if re.fullmatch(r'[A-Za-z]{1,20}', r[1]) else 'unknown',
                        'ready': _list(r[2]) == ['true'] * len(_list(r[2])) and bool(_list(r[2]))})
    return out[:MAX_LIST]


def connectivity(outputs):
    """Parse `probe` rows from the pod-namespace TCP checks: `rc=0` is a completed TCP connect, anything else is the shell's exit code."""
    result = {}
    for label, text in sorted(outputs.items()):
        code, body = split_output(text)
        rc = next((int(m.group(1)) for line in body for m in [re.fullmatch(r'rc=(\d+)', line.strip())] if m), None)
        unavailable = any('no pod namespace available' in line for line in body)
        no_service = any('service address unavailable' in line for line in body)
        result[label] = {'ran': code == 0 and not unavailable and not no_service and rc is not None,
                         'tcp_connect': (rc == 0) if rc is not None and not no_service else None,
                         'exit_code': rc, 'pod_namespace_unavailable': unavailable, 'service_address_unavailable': no_service}
    return result


if __name__ == '__main__':
    raise SystemExit('library only')
