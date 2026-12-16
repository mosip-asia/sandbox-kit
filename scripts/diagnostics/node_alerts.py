#!/usr/bin/env python3
"""Send node alerts of a retained rdi-reference environment to the team's Slack or Discord channel.

  node_alerts.py --environment ID --chain-id chain-N --kubectl PATH --work DIR          (the webhook address is read from KIT_NODE_ALERT_WEBHOOK_URL)

The monitoring chart already evaluates the node rules; it only has no receiver. This writes one into the Secret that holds Alertmanager's configuration. The chart
creates that Secret once and then leaves it alone, so neither Terraform nor a later Helm upgrade undoes the change. The address is a credential: it goes to the
cluster on standard input, and it is never printed, retained as evidence, or put in a plan or in Terraform state.

It first posts a test message, so a wrong address fails before the cluster is touched. It refuses to replace receivers that someone else configured."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/diagnostics'), str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

from app_register_id import CHAIN, Cluster, Refused, held_environment

VARIABLE = 'KIT_NODE_ALERT_WEBHOOK_URL'
NAMESPACE, SECRET = 'cattle-monitoring-system', 'alertmanager-rancher-monitoring-alertmanager'
STATUS = '/api/v1/namespaces/%s/services/http:rancher-monitoring-alertmanager:9093/proxy/api/v2/status' % NAMESPACE
RECEIVER, MARK = 'sandbox-kit-node-alerts', 'sandbox-kit.mosip.io/node-alerts'
ALERTS = ('KubeNodeNotReady', 'KubeNodeUnreachable', 'KubeNodeReadinessFlapping')
SLACK = re.compile(r'https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+\Z')
DISCORD = re.compile(r'(https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)(?:/slack)?/?\Z')


def destination(value):
    """The address Alertmanager's Slack sender posts to. Discord accepts the same messages at its address plus `/slack`."""
    value = (value or '').strip()
    discord = DISCORD.match(value)
    if discord:
        return discord.group(1) + '/slack'
    if not SLACK.match(value):
        raise Refused('webhook_is_not_a_slack_or_discord_address')
    return value


def configuration(url, environment):
    """The chart's own default configuration plus one receiver, for the node alerts only. JSON is valid YAML."""
    quiet = {'equal': ['namespace', 'alertname']}
    return {
        'global': {'resolve_timeout': '5m'},
        'inhibit_rules': [dict(quiet, source_matchers=['severity = critical'], target_matchers=['severity =~ warning|info']),
                          dict(quiet, source_matchers=['severity = warning'], target_matchers=['severity = info']),
                          {'equal': ['namespace'], 'source_matchers': ['alertname = InfoInhibitor'], 'target_matchers': ['severity = info']}],
        'route': {'receiver': 'null', 'group_by': ['namespace'], 'group_wait': '30s', 'group_interval': '5m', 'repeat_interval': '12h',
                  'routes': [{'receiver': RECEIVER, 'group_by': ['alertname', 'node'], 'matchers': ['alertname =~ "%s"' % '|'.join(ALERTS)]}]},
        'receivers': [{'name': 'null'},
                      {'name': RECEIVER, 'slack_configs': [{
                          'api_url': url, 'send_resolved': True,
                          'title': '[{{ .Status | toUpper }}] %s: {{ .CommonLabels.alertname }}' % environment,
                          'text': '{{ range .Alerts }}{{ .Annotations.description }}\n{{ end }}'}]}],
        'templates': ['/etc/alertmanager/config/*.tmpl'],
    }


def send_test(url, environment, *, opener=urllib.request.urlopen):
    body = json.dumps({'text': 'Sandbox Kit: node alerts for %s are being sent to this channel.' % environment}).encode()
    request = urllib.request.Request(url, data=body, headers={'Content-Type': 'application/json', 'User-Agent': 'sandbox-kit'})
    try:
        with opener(request, timeout=20) as response:
            if 200 <= response.status < 300:
                return
    except urllib.error.HTTPError as error:
        error.close()
    except OSError:                                              # URLError included; an error can carry the address, so only the label below is reported
        pass
    raise Refused('webhook_refused_the_test_message')


def install(cluster, url, environment):
    """Put the receiver into Alertmanager's configuration Secret. `replace` carries the version that was read, so a change made meanwhile is refused."""
    _, output, _ = cluster.admin('get', 'secret', SECRET, '-n', NAMESPACE, '-o', 'json')
    secret = json.loads(output)
    metadata, data = secret['metadata'], secret.get('data') or {}
    current = base64.b64decode(data.get('alertmanager.yaml', '')).decode()
    if MARK not in (metadata.get('annotations') or {}) and re.search(r'_configs["\']?[ \t]*:', current):
        raise Refused('alertmanager_already_has_other_receivers')
    metadata.setdefault('annotations', {})[MARK] = environment
    metadata.pop('managedFields', None)
    data['alertmanager.yaml'] = base64.b64encode(json.dumps(configuration(url, environment), indent=1).encode()).decode()
    secret['data'] = data
    cluster.admin('replace', '-f', '-', data=json.dumps(secret).encode())


def wait_until_loaded(cluster, *, attempts=24, sleep=time.sleep):
    """Alertmanager itself reports the receiver. It shows the address as `<secret>`, and the answer is not printed either."""
    for attempt in range(attempts):
        code, output, _ = cluster.admin('get', '--raw', STATUS, check=False)
        if code == 0:
            try:
                if RECEIVER in json.loads(output)['config']['original']:
                    return
            except (ValueError, KeyError, TypeError):
                pass
        if attempt + 1 < attempts:
            sleep(15)
    raise Refused('alertmanager_did_not_load_the_receiver')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--kubectl', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if not CHAIN.fullmatch(args.chain_id):
            raise Refused('chain_id_is_not_a_chain_id')
        url = destination(os.environ.pop(VARIABLE, ''))           # kubectl and the AWS calls below do not inherit it
        import chain_authorization_dispatch as dispatch
        import chain_stage_output
        import kit_environments as ke
        config = ke.load()
        if ke.environment(args.environment, config)['profile'] != 'rdi-reference':
            raise Refused('profile_has_no_alertmanager')
        store = dispatch.authorization_store(args.environment, config)
        chain = held_environment(store, args.environment, args.chain_id, changing=True)
        args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
        kubeconfig = args.work / 'admin.kubeconfig'
        with open(kubeconfig, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(chain_stage_output.read(args.environment, args.chain_id, 'hosts', 'deploy', len(chain['stages']['hosts']), 'hosts/main.kubeconfig', store=store))
        cluster = Cluster('', args.kubectl, kubeconfig, args.work)
        send_test(url, args.environment)
        install(cluster, url, args.environment)
        wait_until_loaded(cluster)
    except Exception as error:
        # Only a fixed label or an error type: the text of an error can hold the address or cluster details, and this log can be public.
        print('Node alerts failed: ' + (str(error) if isinstance(error, Refused) else type(error).__name__))
        return 2
    print('Node alerts are on.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
