mock_provider "helm" {}
mock_provider "kubernetes" {}
variables {
  configuration = {
    environment_id = "sandboxkit"
    shared_base_id = "kit-example"
    profile        = "rdi-reference"
    dns_suffix     = "sandbox.fixture.invalid"
    tags           = { Purpose = "source-topology-preview" }
    environment_vms = {
      main-control   = { count = 3, roles = ["control-plane", "etcd", "worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
      main-etcd      = { count = 3, roles = ["etcd", "worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
      main-worker    = { count = 2, roles = ["worker"], instance_type = "t3a.2xlarge", root_disk_gib = 64, data_disks = {} }
      main-support   = { count = 1, roles = ["nginx", "nfs", "postgresql", "activemq-storage"], instance_type = "t3a.2xlarge", root_disk_gib = 24, data_disks = { nfs = { size_gib = 300, type = "gp3", encrypted = true, retain_on_pause = true }, postgres = { size_gib = 200, type = "gp3", encrypted = true, retain_on_pause = true }, activemq = { size_gib = 30, type = "gp3", encrypted = true, retain_on_pause = true } } }
      observ-control = { count = 1, roles = ["observ-control-plane", "observ-etcd", "observ-worker"], instance_type = "t3a.2xlarge", root_disk_gib = 32, data_disks = {} }
      observ-support = { count = 1, roles = ["observ-nginx", "observ-nfs"], instance_type = "t3a.large", root_disk_gib = 24, data_disks = { nfs = { size_gib = 64, type = "gp3", encrypted = true, retain_on_pause = true } } }
    }
    # Shared access/runner topology is not yet confirmed. Do not interpret zero as no requirement.
    shared_vms                = {}
    shared_inventory_complete = false
    # Empty until chart-specific paths/resources are audited and rendered against the locked packages.
    workload_settings = {}
  }
  applications = jsondecode(<<-JSON
{
  "kubeconfig_path": "offline-main.kubeconfig",
  "kubectl_path": "offline-kubectl",
  "chart_paths": {
    "conf-secrets": "../../../private/upstream-artifacts/522abc611503b4c031bec95d1c0ec94fd19bb9bee32ef7c45f98ea818d735330.tgz",
    "config-server": "../../../private/upstream-artifacts/00129d83b2ee7a88c139c0a5c9e86c2c70a20a18d5ea51bd37739e4204a48e0e.tgz",
    "artifactory": "../../../private/upstream-artifacts/5b0d6c957216cb0846d726849b25168323e1d4d43d3f6b8a420c9eabe0ba489f.tgz",
    "captcha": "../../../private/upstream-artifacts/cbe788b55995fbb804e164a08c7a703c13d7f9e6106091eaf839ea368d69d400.tgz",
    "mock-abis": "../../../private/upstream-artifacts/ef53cd0b1763d00bee9f880f40b14c1190161ea4faa2ade6dcdb7e186ea3f4f0.tgz",
    "mock-mv": "../../../private/upstream-artifacts/ffd8f089633d9d1f8d03af5c382513116700509da9e7ae4e4d0d3de8fef020fc.tgz",
    "kernel-keygen": "../../../private/upstream-artifacts/6b6dd320285221a73d5be22b6b62f742b7860dabd93f9e3a8f661d9ad1fa9456.tgz",
    "keymanager": "../../../private/upstream-artifacts/9bf540a68282022b7ce7f44fa7d4c0df58645ffa67f4548fa0bde7e327199c2c.tgz",
    "websub-consolidator": "../../../private/upstream-artifacts/e19cc27e0bd0274978b289018853a0d3a653210a2df3113b8bfd81cf20d8d3fa.tgz",
    "websub": "../../../private/upstream-artifacts/3198643885f512beab615c31b18f207b8a4014278c90e2cac386aaf65a155753.tgz",
    "mock-smtp": "../../../private/upstream-artifacts/804e27fe7773b445c01cf449d0870fabda2bd76ae917b9bbbfa6f9d74645eab6.tgz",
    "masterdata-loader": "../../../private/upstream-artifacts/af02cb4462009704d49613ead19f65fa680ee73f5cdffdffb46b8025b9d94aca.tgz",
    "authmanager": "../../../private/upstream-artifacts/9901e429aefc2ffafb9d72ae547771f166d0942f68ac81fbc868d1c0163f4054.tgz",
    "auditmanager": "../../../private/upstream-artifacts/f4e2fbbd39f4effdf441b5180a97ba969857a17658817fcdb8dd699385adddf9.tgz",
    "idgenerator": "../../../private/upstream-artifacts/4377997e7fd8ce8051dd7729f960a88691cab3a1a80ba92bb71d903c68219726.tgz",
    "masterdata": "../../../private/upstream-artifacts/b14499eeeb920e2b3fc832ef884d4f3068f6da5c208cc3b94d5827dbf9403519.tgz",
    "otpmanager": "../../../private/upstream-artifacts/b22597281c0d11839e652f51e6fd1bb2856c5412c88c870640c0718bb374089c.tgz",
    "pridgenerator": "../../../private/upstream-artifacts/23c056a984bb1ad6dfab0837f606eb2ca4200aab94e5cf24087ec03fc2e09f79.tgz",
    "ridgenerator": "../../../private/upstream-artifacts/9f4c45b3a242e76a35506508e2b975ae333833aed8c3b7f9eb3b733126d8055e.tgz",
    "syncdata": "../../../private/upstream-artifacts/d33ec6648183fca7b68db78011a6752d4b47df4169226d127b9d064e9201de4b.tgz",
    "notifier": "../../../private/upstream-artifacts/a9a24da3b33e65dd536a13492e8883caeee33ec68718bb838f8c4d58c099db47.tgz",
    "biosdk-service": "../../../private/upstream-artifacts/9b2b521b8e5ed7e1147f5473d6493b4635d8cd8ef991b90afbc51d84028f679f.tgz",
    "packetmanager": "../../../private/upstream-artifacts/e8a41bb58da61549d233d3724f0eb21943e337366018d50ff85e1d3e7003f5ba.tgz",
    "datashare": "../../../private/upstream-artifacts/6cf842671515438b54cc4cb9540e219b534272a60d54f7131db994d0ee77d38f.tgz",
    "prereg-gateway": "../../../private/upstream-artifacts/e307468c762890a443ed9580868a0ec650f6b3552588ff34b5ef69ee1cdc1090.tgz",
    "prereg-application": "../../../private/upstream-artifacts/9b6551d0317e7a59c292b10ccf6a62ded19a3a503d4a0652bda3fdefc8fa6799.tgz",
    "prereg-booking": "../../../private/upstream-artifacts/58527f39d4979129d4fa587681a12711ee4df06e66d69391f3af7dbf7fe7acdc.tgz",
    "prereg-datasync": "../../../private/upstream-artifacts/a5de2cd385713be608d3e432c9127959de24aa0de2f1ea35e7d721fe44739be6.tgz",
    "prereg-batchjob": "../../../private/upstream-artifacts/e6c488cce597b74c3f6fc369d2adb1a7dfed1e452d00b78c3e167c33bb5eefbf.tgz",
    "prereg-ui": "../../../private/upstream-artifacts/722beadc80aedcf10c15579843f1bb6047c57c4a8076f1684e3a2f96a9aa5d3d.tgz",
    "idrepo-saltgen": "../../../private/upstream-artifacts/22a7aadeb743191dd7fcfbe4abc9fc78804e0fd010102ad07675f27240f31f8e.tgz",
    "pms-partner": "../../../private/upstream-artifacts/aa40282277b6bc514a92c0a17bd9b6414b32148ee351ed942c7dcbd185027075.tgz",
    "pms-policy": "../../../private/upstream-artifacts/fe5583e73261c95d10df84463d7519c75e0eb237a44e778863f47f90f76491fd.tgz",
    "pmp-revamp-ui": "../../../private/upstream-artifacts/ca0a31f50f72a0c5f76ed343326f1e0409fa21d17bf47782b17750f6febc8347.tgz",
    "regproc-salt": "../../../private/upstream-artifacts/79e4802882ad0d126a34db6176c68bf5559816d29d924c4919e2a3264a9f3b0a.tgz",
    "admin-hotlist": "../../../private/upstream-artifacts/319c4254875c968b0d1e1dc8f1ee4208b08156282f89587044e0f8cbaafa0b48.tgz",
    "admin-service": "../../../private/upstream-artifacts/63114d8e3a4cf9acede37fc19a66eade1928466b21839c423d027a78e97cfd5d.tgz",
    "admin-ui": "../../../private/upstream-artifacts/24cdfadb394214cb482e3a8a3ed7c736053f064dfd8aa45045795a9645899eef.tgz",
    "ida-keygen": "../../../private/upstream-artifacts/6b6dd320285221a73d5be22b6b62f742b7860dabd93f9e3a8f661d9ad1fa9456.tgz",
    "credential": "../../../private/upstream-artifacts/f73d63cac34b33c87f59c42dccc89c5b48d5ae5a58a0414947180038fd5ad291.tgz",
    "regproc-workflow": "../../../private/upstream-artifacts/e328ffc5eb44cc49e67b5b5171dab96fb70da8823b46eeab3964b4c9865f5faa.tgz",
    "ida-auth": "../../../private/upstream-artifacts/1b8485f6e5eed44c583eef5c29edd60d046b70e2e1ffc972019cc5bb7fe10538.tgz",
    "credentialrequest": "../../../private/upstream-artifacts/64c30b44a41449d68ebc53e1a75156fac5f56543647bf7fb472f3354e9b741f1.tgz",
    "identity": "../../../private/upstream-artifacts/502946c3ea98e9786e05c73a92dc301e103f2e7d834db9085b682b574a229745.tgz",
    "regproc-status": "../../../private/upstream-artifacts/4fb4b7770d83592d5a41da7c08c05a18b7e58c5e56b89126db6da6ad25fa76ba.tgz",
    "regproc-camel": "../../../private/upstream-artifacts/4edb0f01c71771c1cb7f0bf3a25f0353c415170579017c8ae51e3ae050e95c30.tgz",
    "regproc-pktserver": "../../../private/upstream-artifacts/b2057d74a57698b1ae425aa433daa8ef54e08fee7b7d657d144ded59e7a88c6a.tgz",
    "regproc-group1": "../../../private/upstream-artifacts/51e06678b3c67c3711d42f3aa8aafd55531488c9fecdbeacfc0407db4b46a53b.tgz",
    "ida-internal": "../../../private/upstream-artifacts/852c7fa7514600848f6a52679f66788ec3b0a55f9b3ecf532412590d8e3a24d1.tgz",
    "vid": "../../../private/upstream-artifacts/f558428865ff99976b7bc39dbb5ac39febef6e721b77337745917f25736a02c2.tgz",
    "regproc-group2": "../../../private/upstream-artifacts/bca6a54f73a5e57f0ebfd5c6bd33e101ae07077a982a421726b3c9acdee20bd3.tgz",
    "regproc-group3": "../../../private/upstream-artifacts/0505558a5862bfc07d6956dcd14edc184fb725b5296ed917dd97318a51698ca9.tgz",
    "regproc-group4": "../../../private/upstream-artifacts/80dce56cf713ca3e2c3ad8228c6f57e6aaf45406d8a73d0db954cc9809c60e24.tgz",
    "regproc-group5": "../../../private/upstream-artifacts/03ced3d1cf7e82c7d4b5ac58a4fef37752b01b28d61105f7ac0d02c4b6d44b71.tgz",
    "regproc-group6": "../../../private/upstream-artifacts/678430f66edf606ac68aa89e7089a86df267e7176b99cc3b6aeb7fdf9071e9d0.tgz",
    "regproc-group7": "../../../private/upstream-artifacts/1b7a5ee1ee12f32833378a136a4429d24ff02f5b279d4a8900015f97318af825.tgz",
    "regproc-trans": "../../../private/upstream-artifacts/4a28fc2c2a34c11288f86f23cb21902508dbd6e39081f8c33f6838f624fc4b11.tgz",
    "regproc-notifier": "../../../private/upstream-artifacts/0d63ad1f9bc43ed9dbed6606a47e664ff2cdd6f350021628290540f184850a3d.tgz",
    "regproc-reprocess": "../../../private/upstream-artifacts/ace5463a8075dab51bca414d1d56f9fd2f9762fb0a145fb34c10d82c81954450.tgz",
    "regproc-landingzone": "../../../private/upstream-artifacts/7d0b65b7a419e3a3694fd6834b534339031a0bc6a81afe9807ca78a3ad6587cb.tgz",
    "ida-otp": "../../../private/upstream-artifacts/e68fa107a83f83ef23eca65734741fa151450d8774dd7c5b24001657cd3c04ef.tgz",
    "print-service": "../../../private/upstream-artifacts/520d976a2c0fab9ccfaf7e7e29574c07f37bcb2a3e00ec6ac20bdcb875c491ff.tgz",
    "digitalcard": "../../../private/upstream-artifacts/2c77355d20f84c193afc79c4a85f74a04dd02ead09dfc9ec8d1c718839dafda8.tgz",
    "resident": "../../../private/upstream-artifacts/4e73edadd6d6151aee6ee2a191e643ab21031c66c355b8ad49ed80cfd5bae07b.tgz",
    "resident-ui": "../../../private/upstream-artifacts/6403e7b2877a9e79c384742b7245de6b544e680a6f78eed53901c89fafd34972.tgz",
    "partner-onboarder": "../../../private/upstream-artifacts/f36909fa98f9a790d38ba01d38b0a76800a65121d8040503ee766487c735001e.tgz",
    "mosip-file-server": "../../../private/upstream-artifacts/f74aa5763e50e2089dffec7a461a17c773b656f013373ca76021baa488da2188.tgz",
    "regclient": "../../../private/upstream-artifacts/083bf24cafec301f10769f13835423bdeb97eaf221624bd29656f0d12f7dabac.tgz"
  },
  "inputs": {
    "conf-secrets": {
      "path": "../../../private/2.9-mosip-preparation/compiled/conf-secrets.json",
      "sha256": "adb4121d50e9497af5125eb1d116b905cfc45eea85e9c5bb7115dfa9c7f8a483"
    },
    "config-server": {
      "path": "../../../private/2.9-mosip-preparation/compiled/config-server.json",
      "sha256": "990d450468e2f5bc050f014546ea6028f1844050e5c1b7cd24a9439839708570"
    },
    "artifactory": {
      "path": "../../../private/2.9-mosip-preparation/compiled/artifactory.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "captcha": {
      "path": "../../../private/2.9-mosip-preparation/compiled/captcha.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "mock-abis": {
      "path": "../../../private/2.9-mosip-preparation/compiled/mock-abis.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "mock-mv": {
      "path": "../../../private/2.9-mosip-preparation/compiled/mock-mv.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "kernel-keygen": {
      "path": "../../../private/2.9-mosip-preparation/compiled/kernel-keygen.json",
      "sha256": "d52b3be9d3f1dddef7c76984b33ac0ba79f01787c00830402473f0b028e0cfa1"
    },
    "keymanager": {
      "path": "../../../private/2.9-mosip-preparation/compiled/keymanager.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "websub-consolidator": {
      "path": "../../../private/2.9-mosip-preparation/compiled/websub-consolidator.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "websub": {
      "path": "../../../private/2.9-mosip-preparation/compiled/websub.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "mock-smtp": {
      "path": "../../../private/2.9-mosip-preparation/compiled/mock-smtp.json",
      "sha256": "735b4fb8a576cf8f080550e65fb72daabad266093d4241bbf3e5aadb0f0002fa"
    },
    "masterdata-loader": {
      "path": "../../../private/2.9-mosip-preparation/compiled/masterdata-loader.json",
      "sha256": "846a9ba4b2ab03b6cf25a45b0f64cffd3148ba74aae444300179ed3eedc375ea"
    },
    "authmanager": {
      "path": "../../../private/2.9-mosip-preparation/compiled/authmanager.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "auditmanager": {
      "path": "../../../private/2.9-mosip-preparation/compiled/auditmanager.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "idgenerator": {
      "path": "../../../private/2.9-mosip-preparation/compiled/idgenerator.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "masterdata": {
      "path": "../../../private/2.9-mosip-preparation/compiled/masterdata.json",
      "sha256": "be36952de7b0aa8bbcf5545b68cefa1ea2e7907ca32f7ef966b393d422f97c6a"
    },
    "otpmanager": {
      "path": "../../../private/2.9-mosip-preparation/compiled/otpmanager.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "pridgenerator": {
      "path": "../../../private/2.9-mosip-preparation/compiled/pridgenerator.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "ridgenerator": {
      "path": "../../../private/2.9-mosip-preparation/compiled/ridgenerator.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "syncdata": {
      "path": "../../../private/2.9-mosip-preparation/compiled/syncdata.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "notifier": {
      "path": "../../../private/2.9-mosip-preparation/compiled/notifier.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "biosdk-service": {
      "path": "../../../private/2.9-mosip-preparation/compiled/biosdk-service.json",
      "sha256": "c7315074307f68018c4e61269e6f7efadf2db12b299b168b21f43d9cecd80cbb"
    },
    "packetmanager": {
      "path": "../../../private/2.9-mosip-preparation/compiled/packetmanager.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "datashare": {
      "path": "../../../private/2.9-mosip-preparation/compiled/datashare.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "prereg-gateway": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-gateway.json",
      "sha256": "2d029fffe5bf2b9ee9865d08b1b1a9d43abdfd67fe15ddb6ee455ef885522dab"
    },
    "prereg-application": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-application.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "prereg-booking": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-booking.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "prereg-datasync": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-datasync.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "prereg-batchjob": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-batchjob.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "prereg-ui": {
      "path": "../../../private/2.9-mosip-preparation/compiled/prereg-ui.json",
      "sha256": "3912dd54a1c2d583194285440a4175cfd7bd98ea1435f6b6872bc4d3720715f7"
    },
    "idrepo-saltgen": {
      "path": "../../../private/2.9-mosip-preparation/compiled/idrepo-saltgen.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "pms-partner": {
      "path": "../../../private/2.9-mosip-preparation/compiled/pms-partner.json",
      "sha256": "b4044f301c5af62024e4967edb989f9eebfc96a91c38057dad38534b55622a33"
    },
    "pms-policy": {
      "path": "../../../private/2.9-mosip-preparation/compiled/pms-policy.json",
      "sha256": "b4044f301c5af62024e4967edb989f9eebfc96a91c38057dad38534b55622a33"
    },
    "pmp-revamp-ui": {
      "path": "../../../private/2.9-mosip-preparation/compiled/pmp-revamp-ui.json",
      "sha256": "5fb86860a10c5e6c98fbe81a5fc771a593f8150d8ff536f540f495285fa3211b"
    },
    "regproc-salt": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-salt.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "admin-hotlist": {
      "path": "../../../private/2.9-mosip-preparation/compiled/admin-hotlist.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "admin-service": {
      "path": "../../../private/2.9-mosip-preparation/compiled/admin-service.json",
      "sha256": "d237c216067a9c422497778153363dd67ae0e147412d0ab49dacc71da50cee38"
    },
    "admin-ui": {
      "path": "../../../private/2.9-mosip-preparation/compiled/admin-ui.json",
      "sha256": "858e43f7e9a8de1f668336775c0352c24def2b08383a7660bb8e514b6a360e7d"
    },
    "ida-keygen": {
      "path": "../../../private/2.9-mosip-preparation/compiled/ida-keygen.json",
      "sha256": "3bfb4051c0dfc8c2d33c5ca6c4551321db9eb225a1a6c2d0adc83baa53c89935"
    },
    "credential": {
      "path": "../../../private/2.9-mosip-preparation/compiled/credential.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-workflow": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-workflow.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "ida-auth": {
      "path": "../../../private/2.9-mosip-preparation/compiled/ida-auth.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "credentialrequest": {
      "path": "../../../private/2.9-mosip-preparation/compiled/credentialrequest.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "identity": {
      "path": "../../../private/2.9-mosip-preparation/compiled/identity.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-status": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-status.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-camel": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-camel.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-pktserver": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-pktserver.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group1": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group1.json",
      "sha256": "f32e8e4a300293c462365136c45fbdf8036e652309a0551155e3ad3fffc6a4f7"
    },
    "ida-internal": {
      "path": "../../../private/2.9-mosip-preparation/compiled/ida-internal.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "vid": {
      "path": "../../../private/2.9-mosip-preparation/compiled/vid.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group2": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group2.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group3": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group3.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group4": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group4.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group5": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group5.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group6": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group6.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-group7": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-group7.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-trans": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-trans.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-notifier": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-notifier.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-reprocess": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-reprocess.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "regproc-landingzone": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regproc-landingzone.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "ida-otp": {
      "path": "../../../private/2.9-mosip-preparation/compiled/ida-otp.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "print-service": {
      "path": "../../../private/2.9-mosip-preparation/compiled/print-service.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "digitalcard": {
      "path": "../../../private/2.9-mosip-preparation/compiled/digitalcard.json",
      "sha256": "045e7608c7e6cf41e81676997cda8da8d303d6caea32d37fccdc1f5789d603b8"
    },
    "resident": {
      "path": "../../../private/2.9-mosip-preparation/compiled/resident.json",
      "sha256": "8d36ba948710b16b34daa2f4d3b623888577e3f33a81fb117411fbae5065031d"
    },
    "resident-ui": {
      "path": "../../../private/2.9-mosip-preparation/compiled/resident-ui.json",
      "sha256": "15446e272533d2c64f3e4f8eb9b9626b0e61a23f72398006c152f56b3f1fe667"
    },
    "partner-onboarder": {
      "path": "../../../private/2.9-mosip-preparation/compiled/partner-onboarder.json",
      "sha256": "9ed6612673e186850a0b57fb98daa6d49f3ccc05e8d7e08db7e47070e26b2f65"
    },
    "mosip-file-server": {
      "path": "../../../private/2.9-mosip-preparation/compiled/mosip-file-server.json",
      "sha256": "3ac528a91799b19a6de79b616c121b60b4e1cce5c28b2490de3f0f82c35f618c"
    },
    "regclient": {
      "path": "../../../private/2.9-mosip-preparation/compiled/regclient.json",
      "sha256": "d174c26a5bde736687f71599ef9bceae11cf1afd8c307e413f29323b790706b0"
    }
  },
  "lock_path": "../../../upstream-lock.json",
  "postrenderer_path": "../../../scripts/operations/pin_manifest_images.py"
}
JSON
  )
}
run "prepared_reference_owners" {
  command = plan
  assert {
    condition     = output.applications.releases == 67 && output.applications.retained_secret_owners == 1 && !output.applications.runtime_accepted
    error_message = "Every selected MOSIP release requires exactly one prepared owner."
  }
}
run "unavailable_by_default" {
  command = plan
  variables { applications = null }
  assert {
    condition     = output.applications == null
    error_message = "MOSIP preparation must not enable default deployment."
  }
}
run "hackathon_denied" {
  command = plan
  variables { configuration = merge(var.configuration, { profile = "hackathon" }) }
  expect_failures = [var.applications]
}
