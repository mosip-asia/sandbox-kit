#!/usr/bin/env python3
"""Versioned stage handoff coordinates for the future runner orchestrator.

This module only validates identifiers and constructs evidence keys. It grants no
permission to plan or execute, and is not a replacement for the chain guard.
"""
import re

import chain_state_store

IDENTIFIER = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
DIGEST = re.compile(r'[0-9a-f]{64}\Z')
STAGES = frozenset(('capacity', 'public-entry', 'hosts', 'observation', 'rancher', 'platform', 'mosip', 'environment', 'teardown',
                    'pause', 'resume',
                    'esignet-integration', 'esignet-storage', 'esignet-database', 'esignet-iam',
                    'esignet-bootstrap', 'esignet-partner', 'esignet-services', 'esignet-copies',
                    'esignet-journey', 'vpn-journey', 'app'))
ACTIONS = frozenset(('prepare-review', 'plan', 'deploy', 'cleanup', 'reapply', 'recover', 'verify', 'inspect', 'pause', 'resume', 'destroy', 'journey', 'diagnostics', 'net-diagnostics', 'preflight', 'repair'))


def _identifier(name, value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError('invalid ' + name)
    return value


def evidence_prefix(environment, chain_id, stage, action, attempt):
    """Return the unique S3 key prefix for one stage action attempt."""
    _identifier('environment', environment)
    _identifier('chain id', chain_id)
    if stage not in STAGES or action not in ACTIONS:
        raise ValueError('invalid stage or action')
    # Repeatable stages gain an attempt with every pause, resume or journey of a long-lived deployment.
    if type(attempt) is not int or not 1 <= attempt <= (1000 if stage in chain_state_store.REPEATABLE or stage == 'app' else 100):
        raise ValueError('invalid attempt')
    return f'environments/{environment}/chains/{chain_id}/{stage}/{action}/{attempt}/'


def validate_handoff(handoff, environment, chain_id):
    """Validate a handoff's digest and its chain-scoped evidence location.

    The caller must independently fetch and verify the review and evidence;
    accepting a syntactically valid handoff does not authorize a mutation.
    """
    if not isinstance(handoff, dict) or set(handoff) != {'stage', 'action', 'attempt', 'review_sha256', 'evidence_prefix'}:
        raise ValueError('invalid handoff fields')
    digest = handoff['review_sha256']
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError('invalid review digest')
    expected = evidence_prefix(environment, chain_id, handoff['stage'], handoff['action'], handoff['attempt'])
    if handoff['evidence_prefix'] != expected:
        raise ValueError('handoff evidence location does not match its coordinates')
    return dict(handoff)
