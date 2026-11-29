#!/usr/bin/env python3
"""eSignet inputs for a selection-profile environment, with reCAPTCHA on or off.

The setting is environments.<id>.esignet.captcha in sandbox-kit.config.json.
eSignet reads mosip.esignet.captcha.required from two places: its own application
properties (the kit-esignet-application Secret) and config-server's
esignet-default.properties, whose value comes from the override
mosip.esignet.captcha.required.esignet.override. The profile compile sets both to
the same value, so the result does not depend on which source wins:

  off  ""             no auth factor asks for reCAPTCHA; the UI hides it
  on   "send-otp,pwd" the reference policy; needs a real Google reCAPTCHA pair

The eSignet module requires the two key properties at startup, so when the
setting is off the wrapper supplies inert placeholders unless real keys are
given. Turning it on later is a one-line change in the file plus real keys.
The reference environment keeps its existing eSignet preparation path.
"""
import copy
import json

POLICY_ON = 'send-otp,pwd'
POLICY_OFF = ''
KEYS = ('esignet.captcha.site.key', 'esignet.captcha.secret.key')
PLACEHOLDER = 'captcha-disabled-by-environment-setting'


def captcha_policy(captcha):
    return POLICY_ON if captcha else POLICY_OFF


def compile_profile_esignet(config, credentials, base, supplement, cache, captcha, **options):
    from build_esignet_inputs import compile_esignet
    from prepare_esignet_environment import CAPTCHA_TEST_KEYS
    credentials = copy.deepcopy(credentials)
    properties = credentials.setdefault('application_properties', {})
    if captcha:
        values = [properties.get(k) for k in KEYS]
        if any(not isinstance(v, str) or not v or v == PLACEHOLDER or v in CAPTCHA_TEST_KEYS for v in values):
            raise ValueError('eSignet reCAPTCHA is on for this environment: supply a real Google reCAPTCHA pair')
    else:
        for key in KEYS:
            properties.setdefault(key, PLACEHOLDER)
    result = compile_esignet(config, credentials, base, supplement, cache, **options)
    if result.get('enabled'):
        application = json.loads(result['retained']['application']['SPRING_APPLICATION_JSON'])
        application['mosip.esignet.captcha.required'] = captcha_policy(captcha)
        result['retained']['application']['SPRING_APPLICATION_JSON'] = json.dumps(application, sort_keys=True)
        result['captcha_policy'] = 'required' if captcha else 'disabled'
    return result
