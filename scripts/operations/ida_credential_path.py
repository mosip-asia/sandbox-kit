"""Guarded IDA credential-path step for fresh deployments.

IDA needs two things the upstream reference never provides: rows in
ida.uin_hash_salt and its certificates uploaded by the onboarder ida module.
Health checks and Terraform convergence pass without either, and only a real
IDA-backed authentication fails. The onboarder module is enabled natively in
the MOSIP inputs; this step seeds the salts and verifies both outcomes.

The pinned kernel salt generator cannot target IDA: its image CMD passes an
empty -D tableName that Config Server never fills for id-authentication, and
IDA's properties disable Spring Batch jobs. ID Repository's 1000 generator
salts use the same generator and format, and IDA uses its table only for its
own UIN hash lookups, so the step copies them once, insert-only, into an empty
table. A partial or different table is never overwritten.

The onboarder ida module must also have stored two certificates in the kernel
keymanager: PMS stores the signed IDA partner certificate under
PARTNER/mpartner-default-auth, which datashare encrypts every IDA credential
with, and the module uploads IDA's credential certificate under IDA/PUBLIC_KEY.
If the module ran while keymanager could not yet sign (it started before
kernel-keygen finished), its CA uploads still pass but these do not, and every
credential for IDA fails with "Datashare response is null". The step reruns the
module once when either is missing and then requires both.
"""
import configparser
import contextlib
import json
import os
import re

from reference_postgres import ClusterPostgresClient, PostgresCollector
from reference_runtime import digest, read_bound

SALT_ROWS = 1000
SALT = re.compile(r'[A-Za-z0-9+/=_-]{1,36}')
DATABASES = {'kit_ida_path_ida': 'mosip_ida', 'kit_ida_path_idrepo': 'mosip_idrepo', 'kit_ida_path_keymgr': 'mosip_keymgr'}
IDA_KEYS = (('PARTNER', 'mpartner-default-auth'), ('IDA', 'PUBLIC_KEY'))


def keys_query():
    """Current kernel-keymanager certificates the onboarder ida module stores, by app/reference id."""
    count = ("(SELECT count(*) FROM keymgr.key_alias WHERE app_id='%s' AND ref_id='%s' AND NOT COALESCE(is_deleted, false) "
             "AND (key_expire_dtimes IS NULL OR key_expire_dtimes > (now() AT TIME ZONE 'UTC')))")
    return "SELECT json_build_object(" + ', '.join("'%s/%s', %s" % (a, r, count % (a, r)) for a, r in IDA_KEYS) + ");"


def salt_summary(schema):
    return ("SELECT json_build_object('count', count(*), 'digest', md5(COALESCE(string_agg(id::text || ':' || salt, ',' ORDER BY id), ''))) "
            "FROM " + schema + ".uin_hash_salt;")


class IdaCredentialPath:
    def __init__(self, operation):
        self.op, self.commands = operation, operation.commands
        self.sequence = 0

    @contextlib.contextmanager
    def session(self):
        """Reviewed admin connection with only the database name changed."""
        pg = self.op.config['postgres']
        self.op.read(pg['service_file'])
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(pg['service_file']['path'])
        admin = dict(parser[pg['admin_service']])
        services = configparser.ConfigParser(interpolation=None)
        for name, database in DATABASES.items():
            services[name] = dict(admin, dbname=database)
        # Seeding and verification are separate instances in one run; number per command ledger.
        from reference_runtime import next_read_phase
        path = self.commands.work/(next_read_phase(self.commands, 'ida-credential-path-services')+'.conf')
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            services.write(stream, space_around_delimiters=False)
        sha = digest(path.read_bytes())
        if any(k.startswith('PG') for k in os.environ):
            raise ValueError('IDA credential-path SQL forbids inherited libpq settings')
        os.environ['PGSERVICEFILE'] = str(path)
        try:
            client = ClusterPostgresClient(self.op.kube, self.commands, str(path), sha, self.op.lock) if pg.get('in_cluster') else None
            with client.session() if client else contextlib.nullcontext():
                yield {name: PostgresCollector(self.commands, str(path), sha, name, command_prefix=client.prefix if client else None)
                       for name in DATABASES}
        finally:
            os.environ.pop('PGSERVICEFILE', None)

    @staticmethod
    def observe(collectors):
        ida, idrepo = collectors['kit_ida_path_ida'], collectors['kit_ida_path_idrepo']
        result = {'ida_salts': ida._query(salt_summary('ida')), 'idrepo_salts': idrepo._query(salt_summary('idrepo'))}
        result.update(ida._query("SELECT json_build_object('ida_ca_certificates', (SELECT count(*) FROM ida.ca_cert_store));"))
        result['keymanager_ida_keys'] = collectors['kit_ida_path_keymgr']._query(keys_query())
        return result

    @staticmethod
    def missing_keys(observed):
        return [key for key, count in sorted(observed['keymanager_ida_keys'].items()) if count < 1]

    @staticmethod
    def check(observed):
        ida, idrepo = observed['ida_salts'], observed['idrepo_salts']
        problems = []
        if ida['count'] != SALT_ROWS:
            problems.append('ida.uin_hash_salt has %d rows, expected %d' % (ida['count'], SALT_ROWS))
        elif ida['digest'] != idrepo['digest']:
            problems.append('ida.uin_hash_salt differs from the reviewed ID Repository source')
        if observed['ida_ca_certificates'] < 1:
            problems.append('IDA holds no uploaded CA certificates; the onboarder ida module has not run')
        missing = IdaCredentialPath.missing_keys(observed)
        if missing:
            problems.append('the kernel keymanager holds no %s certificate, so datashare cannot encrypt credentials for IDA; '
                            'the onboarder ida module ran before keymanager could sign' % ', '.join(missing))
        return problems

    def copy(self, collectors):
        rows = collectors['kit_ida_path_idrepo']._query(
            "SELECT json_build_object('rows', COALESCE(json_agg(json_build_object('id', id, 'salt', salt) ORDER BY id), '[]'::json)) FROM idrepo.uin_hash_salt;")['rows']
        if len(rows) != SALT_ROWS or any(type(r['id']) is not int or not SALT.fullmatch(str(r['salt'])) for r in rows):
            raise ValueError('ID Repository salts are not the expected %d generator rows' % SALT_ROWS)
        values = ',\n'.join("(%d, '%s', 'sandbox-kit', now())" % (r['id'], r['salt']) for r in rows)
        writer = collectors['kit_ida_path_ida']
        read_bound(writer.path, writer.sha)
        # Insert-only into a table proven empty in the same transaction.
        raw = self.commands.invoke('ida-credential-path-salt-copy', writer.command_prefix + [
            'psql', '-X', '-q', '-A', '-t', '-w', '--set=ON_ERROR_STOP=1', '--dbname=service=' + writer.service], timeout=60,
            input=("BEGIN;\nSET LOCAL statement_timeout = '30s';\nLOCK TABLE ida.uin_hash_salt IN EXCLUSIVE MODE;\n"
                   "DO $$ BEGIN IF EXISTS (SELECT 1 FROM ida.uin_hash_salt) THEN RAISE EXCEPTION 'ida.uin_hash_salt is not empty'; END IF; END $$;\n"
                   "WITH ins AS (INSERT INTO ida.uin_hash_salt (id, salt, cr_by, cr_dtimes) VALUES\n" + values +
                   "\nRETURNING 1) SELECT json_build_object('inserted', count(*)) FROM ins;\nCOMMIT;\n").encode())
        inserted = json.loads(raw)['inserted']
        if inserted != SALT_ROWS:
            raise ValueError('IDA salt copy inserted %d rows' % inserted)
        return inserted

    def ensure(self, rerun_ida_module=None):
        """Seed only an empty IDA table, rerun the onboarder ida module once if its keymanager certificates
        are missing, then require the complete verified outcome."""
        with self.session() as collectors:
            before = self.observe(collectors)
            if before['idrepo_salts']['count'] != SALT_ROWS:
                raise ValueError('ID Repository salts are absent; the reviewed idrepo-saltgen release has not completed')
            seeded = 0
            if before['ida_salts']['count'] == 0:
                seeded = self.copy(collectors)
            after = self.observe(collectors)
        rerun = None
        if rerun_ida_module and self.missing_keys(after):
            rerun = rerun_ida_module()
            with self.session() as collectors:
                after = self.observe(collectors)
        problems = self.check(after)
        if problems:
            raise ValueError('IDA credential path incomplete: ' + '; '.join(problems) +
                             ('' if rerun is None else '; ida module rerun: ' + json.dumps(rerun)))
        return {'salts_seeded': seeded, 'ida_salts': after['ida_salts']['count'],
                'ida_ca_certificates': after['ida_ca_certificates'], 'keymanager_ida_keys': after['keymanager_ida_keys'],
                'ida_module_rerun': rerun, 'verified': True}

    def verify(self):
        """Read-only proof that IDA can resolve credentials and verify partner certificates."""
        with self.session() as collectors:
            observed = self.observe(collectors)
        problems = self.check(observed)
        if problems:
            raise ValueError('IDA credential path incomplete: ' + '; '.join(problems))
        return {'ida_salts': observed['ida_salts']['count'], 'ida_ca_certificates': observed['ida_ca_certificates'],
                'keymanager_ida_keys': observed['keymanager_ida_keys'], 'verified': True}
