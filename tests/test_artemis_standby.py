"""Passive startup must not restart a healthy standby or advertise its broker."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts/operations'))
from pin_manifest_images import prepare_artemis_standby

class StandbyStartup(unittest.TestCase):
    def fixture(self):
        broker={'exec':{'command':['/bin/netcat','-z','localhost','61616']},'initialDelaySeconds':30,'failureThreshold':4}
        return {'kind':'StatefulSet','metadata':{'name':'activemq-activemq-artemis-slave'},
            'spec':{'template':{'spec':{'containers':[{'name':'activemq-activemq-artemis',
                'startupProbe':copy.deepcopy(broker),'readinessProbe':copy.deepcopy(broker),
                'livenessProbe':{'httpGet':{'port':'http'},'initialDelaySeconds':30}}]}}}}
    def test_only_startup_changes_and_repeat_is_stable(self):
        standby=self.fixture();master=copy.deepcopy(standby);master['metadata']['name']='activemq-activemq-artemis-master';before=copy.deepcopy(master)
        ready=copy.deepcopy(standby['spec']['template']['spec']['containers'][0]['readinessProbe'])
        prepare_artemis_standby([master,standby]);container=standby['spec']['template']['spec']['containers'][0]
        self.assertEqual(container['readinessProbe'],ready);self.assertEqual(master,before)
        self.assertEqual(container['startupProbe'],{'httpGet':{'port':'http'},'initialDelaySeconds':30,'failureThreshold':4})
        expected=copy.deepcopy(standby);prepare_artemis_standby([standby]);self.assertEqual(standby,expected)
    def test_changed_source_health_or_missing_standby_is_rejected(self):
        for docs in ([],[self.fixture(),self.fixture()]):
            with self.assertRaises(ValueError):prepare_artemis_standby(docs)
        standby=self.fixture();standby['spec']['template']['spec']['containers'][0]['readinessProbe']['exec']['command'][-1]='other'
        with self.assertRaises(ValueError):prepare_artemis_standby([standby])


class PassiveReadinessEvidence(unittest.TestCase):
    def fixture(self):
        import types
        from reference_release import ReleaseCollector
        actual={'metadata':{'uid':'controller'},'status':{'readyReplicas':0,'updateRevision':'new'},
            'spec':{'selector':{'matchLabels':{'component':'slave'}},'template':{'spec':{'containers':[{'image':'repo/image@sha256:'+'a'*64}]}}}}
        pod={'metadata':{'name':'standby-0','labels':{'controller-revision-hash':'new'},'ownerReferences':[{'kind':'StatefulSet','uid':'controller'}]},
             'spec':{'containers':[{'image':'repo/image@sha256:'+'a'*64,'startupProbe':{'httpGet':{'port':'http'}},'readinessProbe':{'exec':{'command':['/bin/netcat','-z','localhost','61616']}}}]},
             'status':{'phase':'Running','containerStatuses':[{'started':True,'ready':False,'state':{'running':{}}}]}}
        self.primary_ready=1;self.logs=b'Backup Server started; waiting for primary to fail before activating'
        collector=ReleaseCollector.__new__(ReleaseCollector)
        collector.kubernetes=types.SimpleNamespace(obj=lambda cluster,args: {'items':[pod]} if args[1]=='pods' else {'status':{'readyReplicas':self.primary_ready}},call=lambda *args:self.logs)
        return collector,actual,pod
    def test_started_passive_broker_is_healthy_without_publishing_client_readiness(self):
        collector,actual,pod=self.fixture();collector.verify_artemis_standby('main',actual)
    def test_pending_startup_old_template_owner_or_role_is_never_waived(self):
        for case in ('startup','revision','owner','primary','role','readiness'):
            collector,actual,pod=self.fixture()
            if case=='startup':pod['status']['containerStatuses'][0]['started']=False
            elif case=='revision':pod['metadata']['labels']['controller-revision-hash']='old'
            elif case=='owner':pod['metadata']['ownerReferences'][0]['uid']='other'
            elif case=='primary':self.primary_ready=0
            elif case=='role':self.logs=b'normal active broker started'
            else:pod['status']['containerStatuses'][0]['ready']=True
            with self.subTest(case=case),self.assertRaises(ValueError):collector.verify_artemis_standby('main',actual)

if __name__=='__main__':unittest.main()
