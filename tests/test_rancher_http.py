"""HTTP integration stays within its TLS origins and cannot inherit local proxies."""
from pathlib import Path
import sys
import types
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
SELECTION_DOMAIN = ke.environment('hackathon-small')['domain']
from rancher_http import LockedHTTP


class Session:
    def __init__(self): self.calls=[]; self.trust_env=True
    def request(self, method, url, **kwargs): self.calls.append((method,url,kwargs)); return types.SimpleNamespace(status_code=200, content=b'{}')


class RancherHTTP(unittest.TestCase):
    def test_tls_origin_redirect_and_proxy_boundaries(self):
        http=LockedHTTP(types.SimpleNamespace(Session=Session))
        self.assertFalse(http.session.trust_env)
        http.get('https://rancher.sandboxkit.sandbox.fixture.invalid/v3/clusters')
        self.assertEqual(http.session.calls[0][2], {'verify':True,'allow_redirects':False,'timeout':30})
        for url in ['http://rancher.sandboxkit.sandbox.fixture.invalid/v3', 'https://other.invalid/v3', 'https://rancher.sandboxkit.sandbox.fixture.invalid:444/v3']:
            with self.assertRaises(ValueError): http.get(url)
        with self.assertRaises(ValueError): http.get('https://rancher.sandboxkit.sandbox.fixture.invalid/v3',verify=False)
        self.assertEqual(len(http.session.calls),1)


if __name__ == '__main__': unittest.main()
