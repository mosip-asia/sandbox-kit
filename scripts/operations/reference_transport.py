#!/usr/bin/env python3
"""Guarded SSH caller for already-provisioned full-reference foundation hosts.

Does not create, start, stop or delete AWS resources. A future reviewed Actions
controller owns provisioning, deadlines and unconditional scoped disposal.
Default is local preflight only; execution requires an approved hash-bound review.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from aws_session import add_auth_arguments, session
from foundation_runner import wait_for_service
from reference_cluster import verify_inventory, node_configurations, bootstrap, assert_ready_nodes, complete_observation, repair_observation_nginx, repair_nginx
from reference_host import nginx_configuration

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import host_name, load as load_config, reference_identity
import kit_environments as ke
ROOT = '/home/ubuntu/kit-reference'


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): digest.update(block)
    return digest.hexdigest()


def source_hashes():
    names=['reference_transport.py','reference_execution.py','reference_acceptance.py','reference_inputs.py','reference_cluster.py','reference_host.py','public_access_routes.py','foundation_runner.py','foundation_support.py',
           'foundation_rke2.py','install_locked_os.py','aws_session.py','with_guard.py',
           'reference_runtime.py','reference_collectors.py','reference_isolation.py','reference_initialization.py','reference_checkpoints.py','reference_checkpoint_store.py','reference_postgres.py','reference_bootstrap.py','reference_iam.py','rancher_http.py','rancher_integration.py']
    paths=[KIT/'scripts/operations'/name for name in names]
    paths += [p for p in (KIT/'terraform/upstream/infra-foundation').rglob('*') if p.is_file()]
    paths += [KIT/'terraform/os-package-payloads.json', KIT/'terraform/os-package-lock.json',
              KIT/'sandbox-kit.config.json', KIT/'scripts/implementation/kit_environments.py']
    return {str(p.relative_to(KIT)):sha(p) for p in sorted(paths)}


def preflight(review, inventory, materials):
    ref = reference_identity()
    if review.get('scope') != ref['id'] + '-reference-host-bootstrap' or review.get('source_hashes') != source_hashes() or review.get('lock_sha256') != sha(KIT/'upstream-lock.json'):
        raise ValueError('Reference source/lock differs from reviewed bytes')
    if review.get('phase') not in ['deploy','reapply']:
        raise ValueError('Only deployment and normal reapply are prepared')
    hosts=verify_inventory(inventory);node_configurations(inventory)
    expiry=datetime.datetime.fromisoformat(review['expires_at'].replace('Z','+00:00'))
    now=datetime.datetime.now(datetime.timezone.utc)
    if expiry.tzinfo is None or not now<expiry<=now+datetime.timedelta(hours=6):
        raise ValueError('Review must remain within its six-hour execution window')
    expected={'tls/main.crt','tls/main.key','tls/observ.crt','tls/observ.key'}
    if set(review['material_hashes']) != expected:
        raise ValueError('Explicit reviewed TLS material for both private support hosts required')
    for name,digest in review['material_hashes'].items():
        path=materials/name
        if path.is_symlink() or path.stat().st_mode & 0o077 or sha(path)!=digest:
            raise ValueError('Protected TLS material changed after review')
    if not re.fullmatch('vpc-[0-9a-f]{8,17}',review['vpc_id']):
        raise ValueError('Explicit reviewed VPC required')
    if any(host.get('data_disks') for name,host in hosts.items() if '-support-' not in name):
        raise ValueError('Only support hosts own reviewed reference data disks')
    volumes={disk['volume_id'] for host in hosts.values() for disk in host.get('data_disks',{}).values()}
    if len(review['initialize_volume_ids'])!=len(set(review['initialize_volume_ids'])) or not set(review['initialize_volume_ids']).issubset(volumes) or (review['phase']=='reapply' and review['initialize_volume_ids']):
        raise ValueError('Only explicit fresh owned volumes may be initialized')
    if review.get('resume_from') not in (None, 'main-nginx', 'observation-nginx', 'nginx'):
        raise ValueError('Unsupported host recovery boundary')
    if review.get('resume_from') in ('observation-nginx', 'nginx') and (review['phase'] != 'reapply' or review['initialize_volume_ids']):
        raise ValueError('NGINX-only repair cannot initialize any data or cluster')
    if review.get('resume_from') == 'main-nginx':
        observ_volume = hosts[host_name(ref['id'], 'observ', 'support')]['data_disks']['nfs']['volume_id']
        if review['phase'] != 'deploy' or not set(review['initialize_volume_ids']).issubset({observ_volume}):
            raise ValueError('Observation recovery cannot initialize Main data volumes')
    for cluster,expected_disks in [('main',{'nfs','postgres','activemq'}),('observ',{'nfs'})]:
        disks=hosts[host_name(ref['id'],cluster,'support')]['data_disks']
        if set(disks)!=expected_disks or any(not re.fullmatch('vol-[0-9a-f]{17}',d['volume_id']) or d['encrypted'] is not True for d in disks.values()):
            raise ValueError('Support hosts require distinct explicit encrypted data disks')
    if len(volumes)!=4:
        raise ValueError('Four distinct support data volume owners required')
    for cluster in ['main','observ']: nginx_configuration(nginx_config(hosts,review,cluster))
    return hosts


def nginx_config(hosts,review,cluster):
    ref=reference_identity()
    name=host_name(ref['id'],cluster,'support');host=hosts[name]
    nodes=[h['private_ip'] for n,h in sorted(hosts.items()) if n.startswith(ref['id']+'-'+cluster+'-') and '-support-' not in n]
    controls=[h['private_ip'] for n,h in sorted(hosts.items()) if n.startswith(ref['id']+'-'+cluster+'-control-')]
    config = {'account':ref['account'],'region':ref['region'],'instance_id':host['id'],'private_ip':host['private_ip'],'environment':ref['id'],'domain':ref['domain'],'kind':'mosip' if cluster=='main' else 'observation','node_ips':nodes,'control_ips':controls,'public_hosts':review['main_public_hosts'] if cluster=='main' else [ref['hosts']['rancher'],ref['hosts']['iam-observ']]}
    if cluster == 'main':
        selected = ke.selected_public_applications(ref['id'])
        if review.get('public_applications', []) != selected:
            raise ValueError('Public applications differ from the registered configuration and reviewed host scope')
        if selected:
            config['public_applications'] = selected
    return config


def verify_ec2(hosts, instances, volumes, vpc):
    required=reference_identity()['identity_tags']
    by_id={row['InstanceId']:row for row in instances}
    if len(instances)!=len(hosts) or set(by_id)!={host['id'] for host in hosts.values()}:
        raise ValueError('AWS instance inventory differs from the reviewed hosts')
    for host in hosts.values():
        row=by_id[host['id']];tags={t['Key']:t['Value'] for t in row.get('Tags',[])}
        if any(tags.get(k)!=v for k,v in required.items()) or row['VpcId']!=vpc or row['PrivateIpAddress']!=host['private_ip'] or row.get('PublicIpAddress') or row['ImageId']!=load_config()['compute']['ami_id'] or row['State']['Name']!='running' or row.get('MetadataOptions',{}).get('HttpTokens')!='required':
            raise ValueError('Reference EC2 identity, ownership or private placement differs')
    expected={disk['volume_id']:(host['id'],disk) for host in hosts.values() for disk in host.get('data_disks',{}).values()}
    if len(volumes)!=len(expected) or {v['VolumeId'] for v in volumes}!=set(expected):
        raise ValueError('AWS support volume inventory differs from review')
    for row in volumes:
        owner,disk=expected[row['VolumeId']];tags={t['Key']:t['Value'] for t in row.get('Tags',[])}
        if any(tags.get(k)!=v for k,v in required.items()) or not row['Encrypted'] or row['Size']!=disk['size_gib'] or len(row['Attachments'])!=1 or row['Attachments'][0]['InstanceId']!=owner or row['Attachments'][0]['State']!='attached':
            raise ValueError('Support volume ownership, encryption or attachment differs')


class Transport:
    def __init__(self,args,review,hosts,env,aws):
        self.args,self.review,self.hosts,self.env,self.aws=args,review,hosts,env,aws
        self.known=args.work/'known_hosts';self.authenticated={};self.timings=[];self.phases=[]
        self.expiry=datetime.datetime.fromisoformat(review['expires_at'].replace('Z','+00:00'))
        now=datetime.datetime.now(datetime.timezone.utc)
        if self.expiry.tzinfo is None or not now<self.expiry<=now+datetime.timedelta(hours=6):
            raise ValueError('Execution review must expire within the six-hour live window')

    def run(self,command,data=None,timeout=1200,sensitive=False,stdin=None):
        remaining=(self.expiry-datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        if remaining<=0:raise RuntimeError('Reviewed execution window expired; caller must dispose resources')
        start=time.monotonic();result=subprocess.run(command,input=data,stdin=stdin,capture_output=True,env=self.env,timeout=min(timeout,remaining))
        with (self.args.work/'operations.log').open('ab') as log:
            log.write(('$ '+shlex.join(command)+'\n').encode())
            if result.returncode:
                # Failure output remains private and is uploaded by the
                # failure diagnostics step under the chain's SSE-KMS key.
                log.write(b'[failed stdout]\n'+result.stdout+b'\n[failed stderr]\n'+result.stderr)
            else:
                log.write(b'[protected output omitted]\n' if sensitive else result.stdout+result.stderr)
        (self.args.work/'operations.log').chmod(0o600)
        self.timings.append({'operation':Path(command[0]).name,'seconds':round(time.monotonic()-start,3),'exit_code':result.returncode})
        if result.returncode:raise RuntimeError('Reference host operation failed')
        return result.stdout

    def options(self,name):
        host=self.hosts[name]
        return ['-i',str(self.args.ssh_key.resolve()),'-o','BatchMode=yes','-o','StrictHostKeyChecking=accept-new','-o','GlobalKnownHostsFile=/dev/null','-o','HashKnownHosts=no','-o','HostKeyAlgorithms=ssh-ed25519','-o','UserKnownHostsFile='+str(self.known.resolve()),'-o','HostKeyAlias='+host['id'],'-o','ConnectTimeout=10']

    def remote(self,name,command,data=None,sensitive=False,timeout=1200):
        return self.run(['ssh']+self.options(name)+['ubuntu@'+self.hosts[name]['private_ip'],command],data,timeout,sensitive)

    def copy(self,name,source,target):
        if source.is_dir():
            self.remote(name,'umask 077; mkdir -p '+shlex.quote(target))
            # Reuse the small runner's streaming transfer; do not buffer airgap archives.
            with subprocess.Popen(['tar','--exclude=__pycache__','-C',str(source),'-cf','-','.'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as archive:
                try:
                    self.run(['ssh']+self.options(name)+['ubuntu@'+self.hosts[name]['private_ip'],'tar -xf - -C '+shlex.quote(target)],stdin=archive.stdout)
                except BaseException:
                    archive.stdout.close()
                    if archive.poll() is None: archive.terminate()
                    try: archive.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        archive.kill(); archive.wait(timeout=10)
                    raise
                archive.stdout.close()
                # EOF means the archive stream is complete, but the producer can
                # still be finishing its exit. Killing it here races a healthy
                # transfer on Linux. Wait once, with bounded failure cleanup.
                try: code=archive.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    archive.terminate()
                    try: archive.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        archive.kill(); archive.wait(timeout=10)
                    raise RuntimeError('Reference archive producer exceeded its completion deadline') from None
                if code: raise RuntimeError('Reference artifact archive transfer failed')
        else:self.run(['scp']+self.options(name)+[str(source),'ubuntu@'+self.hosts[name]['private_ip']+':'+target])

    def authenticate(self):
        # Follow pinned Infra's per-run accept-new policy. OpenSSH records the
        # first key and rejects changes on every later SSH/SCP connection.
        for name,host in sorted(self.hosts.items()):
            self.remote(name,'true')
        fingerprints=self.run(['ssh-keygen','-lf',str(self.known),'-E','sha256']).decode()
        self.authenticated={parts[2]:parts[1] for line in fingerprints.splitlines()
                            if len(parts:=line.split())==4 and parts[3]=='(ED25519)'}
        if set(self.authenticated)!={host['id'] for host in self.hosts.values()}:
            raise ValueError('Per-operation SSH host identity handoff is incomplete')

    def configure(self,name,kind,config):
        target=self.args.work/(name+'-'+kind+'.json');target.write_text(json.dumps(config)+'\n');target.chmod(0o600)
        self.copy(name,target,ROOT+'/configuration.json')
        helper = self.review['source_hashes']['scripts/operations/reference_host.py']
        if not re.fullmatch('[0-9a-f]{64}', helper):
            raise ValueError('Reviewed host helper digest required')
        check = "printf '%s  %s\\n' " + helper + ' ' + ROOT + '/operations/reference_host.py | sha256sum -c - >/dev/null && '
        route_arg = ''
        if kind == 'nginx' and config.get('public_applications'):
            routes = self.review['source_hashes']['scripts/operations/public_access_routes.py']
            if not re.fullmatch('[0-9a-f]{64}', routes):
                raise ValueError('Reviewed public route helper digest required')
            route_arg = ' --public-routes-sha256 ' + routes
        self.remote(name,check+'sudo /usr/bin/python3 '+ROOT+'/operations/reference_host.py --kind '+kind+' --configuration '+ROOT+'/configuration.json --lock '+ROOT+'/upstream-lock.json --lock-sha256 '+sha(KIT/'upstream-lock.json')+' --helper-sha256 '+helper+route_arg+' --source-directory '+ROOT+'/infra-foundation --artifact-directory '+ROOT+'/rke2 --execute-reviewed-bootstrap')

    def install_os(self,name,host):
        self.remote(name,'umask 077; mkdir -p '+ROOT)
        for source,target in [(KIT/'scripts/operations','operations'),(KIT/'upstream-lock.json','upstream-lock.json'),(KIT/'terraform/os-package-payloads.json','os-package-payloads.json'),(KIT/'terraform/upstream/infra-foundation','infra-foundation'),(self.args.artifacts/'os','os')]:self.copy(name,source,ROOT+'/'+target)
        self.remote(name,'sudo /usr/bin/python3 '+ROOT+'/operations/install_locked_os.py --manifest '+ROOT+'/os-package-payloads.json --manifest-sha256 '+sha(KIT/'terraform/os-package-payloads.json')+' --payload-directory '+ROOT+'/os --instance-id '+host['id']+' --account '+load_config()['aws']['account_id']+' --region '+load_config()['aws']['region']+' --execute-reviewed-install')
        if '-support-' not in name:self.copy(name,self.args.artifacts/'rke2',ROOT+'/rke2')

    def prepare_recovery(self,name,host):
        # Refresh the small reviewed helpers; retained packages and archives are
        # verified in place rather than reinstalled or transferred again.
        for source,target in [(KIT/'scripts/operations','operations'),(KIT/'upstream-lock.json','upstream-lock.json'),(KIT/'terraform/os-package-payloads.json','os-package-payloads.json'),(KIT/'terraform/upstream/infra-foundation','infra-foundation')]:
            self.copy(name,source,ROOT+'/'+target)
        script = (
            "import hashlib,json,pathlib,subprocess\n"
            "p=pathlib.Path('"+ROOT+"/os-package-payloads.json')\n"
            "assert hashlib.sha256(p.read_bytes()).hexdigest()=='"+sha(KIT/'terraform/os-package-payloads.json')+"'\n"
            "for package in json.loads(p.read_bytes())['packages']:\n"
            " actual=subprocess.check_output(['dpkg-query','-W','-f=${Version}\\t${Architecture}\\t${db:Status-Status}',package['package']],text=True)\n"
            " assert actual==package['version']+'\\t'+package['architecture']+'\\tinstalled', package['package']\n"
        )
        self.remote(name,'sudo /usr/bin/python3 -c '+shlex.quote(script))
        if name == host_name(reference_identity()['id'], 'observ', 'control'):
            script = "import json,sys; sys.path.insert(0,'"+ROOT+"/operations'); from pathlib import Path; from foundation_rke2 import verified_artifacts; verified_artifacts(json.loads(Path('"+ROOT+"/upstream-lock.json').read_bytes()),Path('"+ROOT+"/rke2'))"
            self.remote(name,'sudo /usr/bin/python3 -c '+shlex.quote(script))

    def support(self,name,host,cluster):
        ref=reference_identity()
        clients=[h['private_ip']+'/32' for n,h in sorted(self.hosts.items()) if n.startswith(ref['id']+'-'+cluster+'-') and '-support-' not in n]
        initial=self.review['initialize_volume_ids']
        if cluster=='main':
            config={'account':ref['account'],'region':ref['region'],'instance_id':host['id'],'domain':ref['domain'],'volumes':{role:disk['volume_id'] for role,disk in host['data_disks'].items()},'initialize_volume_ids':[disk['volume_id'] for disk in host['data_disks'].values() if disk['volume_id'] in initial],'client_cidrs':clients,'nfs_uid':1001,'nfs_gid':1001,'nfs_mode':'0777','node_private_ip':self.hosts[host_name(ref['id'],'main','control')]['private_ip']}
            target=self.args.work/'main-support.json';target.write_text(json.dumps(config));target.chmod(0o600);self.copy(name,target,ROOT+'/support.json')
            self.remote(name,'sudo /usr/bin/python3 '+ROOT+'/operations/foundation_support.py --configuration '+ROOT+'/support.json --execute-reviewed-bootstrap')
        else:
            volume=host['data_disks']['nfs']['volume_id']
            self.configure(name,'observ-nfs',{'account':ref['account'],'region':ref['region'],'instance_id':host['id'],'private_ip':host['private_ip'],'environment':ref['id'],'domain':ref['domain'],'volume_id':volume,'initialize_volume_ids':[volume] if volume in initial else [],'client_cidrs':clients})

    def rke2(self,name,config):self.configure(name,'rke2',config)

    def token(self,primary,joining):
        value=self.remote(primary,'sudo cat /etc/rancher/rke2/kit-token',sensitive=True)
        if not re.fullmatch(b'[0-9a-f]{64}\n?',value):raise ValueError('Unexpected protected primary cluster token')
        script="import pathlib,sys,os\nos.umask(0o077)\np=pathlib.Path('/etc/rancher/rke2'); p.mkdir(parents=True,exist_ok=True,mode=0o700)\nt=p/'kit-token'; v=sys.stdin.buffer.read()\nif t.is_symlink() or (t.exists() and (t.read_bytes()!=v or t.stat().st_mode & 0o077)): raise ValueError('Retained token differs or has unsafe permissions')\nif not t.exists(): t.write_bytes(v)\n"
        self.remote(joining,'sudo /usr/bin/python3 -c '+shlex.quote(script),data=value,sensitive=True)

    def nodes(self,primary):
        cluster='observ' if '-observ-' in primary else 'main'
        def read():
            response=json.loads(self.remote(primary,'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml --request-timeout=15s get nodes -o json',timeout=30))
            try:assert_ready_nodes({'vm_count':11,'hosts':self.hosts},cluster,response)
            except ValueError:raise RuntimeError('Reference nodes are not ready yet')
            return response
        return wait_for_service(read,timeout=600)

    def nginx(self,name,host,cluster):
        self.remote(name,'sudo install -d -m 0700 /etc/sandbox-kit/tls')
        for source,target in [(cluster+'.crt','fullchain.pem'),(cluster+'.key','privkey.pem')]:
            self.copy(name,self.args.materials/'tls'/source,ROOT+'/tls-material')
            self.remote(name,'sudo install -m 0600 '+ROOT+'/tls-material /etc/sandbox-kit/tls/'+target+' && rm -f '+ROOT+'/tls-material')
        self.configure(name,'nginx',nginx_config(self.hosts,self.review,cluster))

    def handoffs(self):
        records={}
        ref=reference_identity()
        for cluster in ['main','observ']:
            primary=host_name(ref['id'],cluster,'control')
            raw=self.remote(primary,'sudo cat /etc/rancher/rke2/rke2.yaml',sensitive=True)
            if raw.count(b'https://127.0.0.1:6443')!=1: raise ValueError('Unexpected primary kubeconfig endpoint')
            raw=raw.replace(b'https://127.0.0.1:6443',('https://'+self.hosts[host_name(ref['id'],cluster,'support')]['private_ip']+':6443').encode())
            path=self.args.work/(cluster+'.kubeconfig');path.write_bytes(raw);path.chmod(0o600)
            records[cluster+'_kubeconfig']={'path':str(path.resolve()),'sha256':sha(path)}
        raw=self.remote(host_name(ref['id'],'main','support'),'sudo cat /var/lib/sandbox-kit/postgres.password',sensitive=True)
        path=self.args.work/'postgres.password';path.write_bytes(raw);path.chmod(0o600)
        records['postgres_password']={'path':str(path.resolve()),'sha256':sha(path)}
        return records

    def inspect(self):
        """Collect service state after a failed bootstrap without changing hosts."""
        records = {}
        command = (
            "for unit in rke2-server rke2-agent nginx postgresql; do "
            "state=$(systemctl is-active $unit 2>/dev/null || true); "
            "printf '%s=%s\\n' $unit ${state:-absent}; done"
        )
        for name in sorted(self.hosts):
            states = {}
            for row in self.remote(name, command, timeout=30).decode().splitlines():
                unit, state = row.split('=', 1)
                states[unit] = state
            records[name] = states
        return records

    def inspect_diagnostics(self):
        """Retain bounded read-only diagnostics privately, including failed reads."""
        records = {}
        ref = reference_identity()
        for name in sorted(self.hosts):
            reads = {
                'services': 'systemctl show rke2-server rke2-agent --property=ActiveState,SubState,Result,ExecMainStatus; sudo journalctl -u rke2-server -u rke2-agent --no-pager -n 120 -o short-iso',
                'processes': 'ps -eo pid,ppid,etimes,comm',
                # A crash-looping service keeps only its latest start in the tail above; keep the errors of earlier starts too.
                'resources': ('free -m; df -h / /var/lib/rancher; sudo dmesg -T | grep -iE "out of memory|oom-kill|killed process" | tail -20; '
                              'sudo journalctl -u rke2-server -u rke2-agent --since -90min --no-pager -o short-iso '
                              '| grep -iE "level=(error|fatal)|\\"level\\":\\"(error|fatal)\\"|panic|exited|failed with result" | tail -80'),
            }
            if '-support-' in name:
                reads['support'] = 'sudo nginx -t; sudo journalctl -u nginx -u postgresql@15-main -u nfs-server --no-pager -n 80 -o short-iso; sudo ss -lntp'
                reads['nginx-candidate'] = 'sudo ls -l /etc/nginx/nginx.conf /etc/nginx/kit-candidate.conf /etc/sandbox-kit/tls/; if sudo test -f /etc/nginx/kit-candidate.conf; then sudo nginx -t -c /etc/nginx/kit-candidate.conf; fi'
                reads['storage'] = 'findmnt --json; lsblk --json -o NAME,SERIAL,UUID,FSTYPE,MOUNTPOINT; sudo exportfs -v'
                if name == host_name(ref['id'], 'main', 'support'):
                    # Why a client cannot reach the private Kubernetes API through this host: proxy errors, the
                    # connection states on the API ports, and a direct health check of each main control node.
                    controls = [self.hosts[n]['private_ip'] for n in sorted(self.hosts) if '-main-control-' in n]
                    reads['api-proxy'] = ('sudo tail -n 40 /var/log/nginx/error.log; sudo ss -tan "( sport = :6443 or dport = :6443 )" | head -40; '
                                          'sudo iptables -S 2>&1 | head -40; sudo nft list ruleset 2>&1 | head -40; sudo ufw status 2>&1 | head -10; ip route get 10.0.1.4 2>&1; '
                                          + '; '.join('printf "control=%s " ' + ip + '; curl -sk -o /dev/null -w "%{http_code} %{time_total}s\\n" --max-time 5 https://' + ip + ':6443/healthz' for ip in controls))
                if name == host_name(ref['id'], 'main', 'support'):
                    reads['postgres'] = 'sudo -u postgres psql -X -p 5433 -At -c "SELECT version(); SHOW data_directory;"'
            if name.endswith('-control-1'):
                kubectl = 'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml --request-timeout=15s '
                reads.update({resource: kubectl+'get '+resource+' -A -o json'
                              for resource in ('nodes', 'pods', 'events')})
                reads['cluster-identity'] = kubectl+'get namespace kube-system -o json'
                if name == host_name(ref['id'], 'main', 'control'):
                    reads['rancher-agent'] = kubectl+'get deployment cattle-cluster-agent -n cattle-system --ignore-not-found -o json'
                reads['dns'] = 'for host in ' + ref['domain'] + ' ' + ' '.join(ref['hosts'][p] for p in ('probe', 'rancher', 'iam-observ')) + '; do printf "host=%s\\n" "$host"; getent ahostsv4 "$host"; done'
            records[name] = {}
            for label, command in reads.items():
                # Keep errors as evidence without aborting reads on other hosts.
                raw = self.remote(name, '{ '+command+'; } 2>&1; rc=$?; printf "\\nKIT_DIAGNOSTIC_EXIT=%s\\n" "$rc"; exit 0',
                                  sensitive=True, timeout=45)
                path = self.args.work/(name+'-'+label+'.diagnostic')
                path.write_bytes(raw); path.chmod(0o600)
                records[name][label] = {'path':str(path), 'sha256':sha(path)}
        return records



def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['review','inventory','materials','artifacts','work','output']:
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--review-sha256',required=True)
    parser.add_argument('--ssh-key',type=Path)
    parser.add_argument('--execute-reviewed-bootstrap',action='store_true')
    parser.add_argument('--inspect-reviewed-bootstrap',action='store_true')
    ref=reference_identity()
    parser.add_argument('--account',choices=[ref['account']],default=ref['account'])
    parser.add_argument('--region',choices=[ref['region']],default=ref['region'])
    add_auth_arguments(parser)
    args=parser.parse_args()
    if sha(args.review)!=args.review_sha256 or args.review.stat().st_mode & 0o077:raise ValueError('Protected review changed')
    review=json.loads(args.review.read_bytes())
    if sha(args.inventory)!=review['inventory_sha256']:raise ValueError('Reviewed host inventory changed')
    inventory=json.loads(args.inventory.read_bytes());hosts=preflight(review,inventory,args.materials)
    if not args.execute_reviewed_bootstrap and not args.inspect_reviewed_bootstrap:
        print(json.dumps({'preflight_passed':True,'hosts':11,'executed':False}));return
    if args.execute_reviewed_bootstrap and args.inspect_reviewed_bootstrap:
        raise ValueError('Choose host inspection or bootstrap, not both')
    if os.environ.get('KIT_OPERATION_GUARD')!='environment/'+ref['id'] or review.get('approved') is not True or not review.get('execution_authorization_id'):
        raise ValueError('An approved reference review and active environment guard are required')
    if args.profile and args.profile!=ref['profile']:raise ValueError('Only the registered AWS profile is permitted')
    if not args.ssh_key or args.ssh_key.stat().st_mode & 0o077 or sha(args.ssh_key)!=review['ssh_key_sha256']:
        raise ValueError('Protected reviewed SSH key required')
    os.umask(0o077);args.work.mkdir(parents=True,mode=0o700,exist_ok=True)
    if any(args.work.iterdir()) or args.work.stat().st_mode & 0o077:raise ValueError('Use a fresh private per-operation work directory')
    env,aws=session(args);transport=Transport(args,review,hosts,env,aws)
    instances=json.loads(transport.run(aws+['ec2','describe-instances','--instance-ids']+[h['id'] for h in hosts.values()]+['--output','json']))
    volume_ids=[disk['volume_id'] for host in hosts.values() for disk in host.get('data_disks',{}).values()]
    volumes=json.loads(transport.run(aws+['ec2','describe-volumes','--volume-ids']+volume_ids+['--output','json']))['Volumes']
    verify_ec2(hosts,[host for row in instances['Reservations'] for host in row['Instances']],volumes,review['vpc_id'])
    transport.authenticate()
    if args.inspect_reviewed_bootstrap:
        result = {'status':'inspected', 'environment':ref['id'], 'phase':review['phase'],
                  'ssh_trust_policy':'accept-new-per-operation',
                  'authenticated_host_fingerprints':transport.authenticated,
                  'service_states':transport.inspect(),
                  'diagnostics':transport.inspect_diagnostics(), 'runtime_accepted':False,
                  'scoped_disposal_required_by_caller':True}
        args.output.write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result)); return
    def timed(phase,callback):
        def invoke(*values):
            start=time.monotonic();status='failed'
            try:
                value=callback(*values);status='passed';return value
            finally:transport.phases.append({'phase':phase,'host':values[0],'seconds':round(time.monotonic()-start,3),'status':status})
        return invoke
    try:
        if review.get('resume_from') == 'observation-nginx':
            result=repair_observation_nginx(inventory,timed('prepare-recovery',transport.prepare_recovery),timed('aggregate-ready',transport.nodes),timed('nginx',transport.nginx))
        elif review.get('resume_from') == 'nginx':
            result=repair_nginx(inventory,timed('prepare-recovery',transport.prepare_recovery),timed('aggregate-ready',transport.nodes),timed('nginx',transport.nginx))
        elif review.get('resume_from') == 'main-nginx':
            result=complete_observation(inventory,timed('prepare-recovery',transport.prepare_recovery),timed('support',transport.support),timed('rke2',transport.rke2),timed('aggregate-ready',transport.nodes),timed('nginx',transport.nginx))
        else:
            result=bootstrap(inventory,timed('locked-os',transport.install_os),timed('support',transport.support),timed('rke2',transport.rke2),timed('token-handoff',transport.token),timed('aggregate-ready',transport.nodes),timed('nginx',transport.nginx))
        handoffs=transport.handoffs()
    except Exception:
        args.output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        args.output.write_text(json.dumps({'status':'failed','phase':review['phase'],'environment':ref['id'],'phase_durations':transport.phases,'scoped_disposal_required_by_caller':True,'runtime_accepted':False},indent=2)+'\n')
        raise RuntimeError('Reference bootstrap failed; stop dependent work and perform reviewed scoped disposal') from None
    result.update(ssh_trust_policy='accept-new-per-operation',inventory_sha256=review['inventory_sha256'],expires_at=review['expires_at'],execution_authorization_id=review['execution_authorization_id'],private_handoffs=handoffs,environment=ref['id'],profile='rdi-reference',domain=ref['domain'],phase=review['phase'],authenticated_host_fingerprints=transport.authenticated,host_identity_lock_sha256=sha(KIT/'upstream-lock.json'),timings=transport.timings,phase_durations=transport.phases,cloud_resources_created=False,scoped_disposal_required_by_caller=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))


if __name__=='__main__':main()
