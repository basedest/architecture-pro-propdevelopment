#!/usr/bin/env python3
"""Extract selected Kubernetes audit events without exporting request URIs or secrets."""
import argparse
import json
import sys
from datetime import datetime, timezone


MONITOR = 'system:serviceaccount:secure-ops:monitoring'
STAGES = {'ResponseStarted': 1, 'ResponseComplete': 2, 'Panic': 2}
WRITES = {'create', 'update', 'patch'}
CONTAINERS = ('containers', 'initContainers', 'ephemeralContainers')


def obj(value):
    return value if isinstance(value, dict) else {}


def array(value):
    return value if isinstance(value, list) else []


def strings(source, *keys):
    return {key: source[key] for key in keys if isinstance(source.get(key), str)}


def privileged_flags(body):
    result = {}
    spec = obj(body.get('spec'))
    for kind in CONTAINERS:
        flagged = [strings(c, 'name') | {'securityContext': {'privileged': True}}
                   for c in map(obj, array(spec.get(kind)))
                   if obj(c.get('securityContext')).get('privileged') is True]
        if flagged:
            result[kind] = flagged
    return {'spec': result} if result else {}


def admin_binding(body):
    ref = strings(obj(body.get('roleRef')), 'apiGroup', 'kind', 'name')
    if ref.get('kind') == 'ClusterRole' and ref.get('name') == 'cluster-admin':
        return {'roleRef': ref, 'subjects': [strings(s, 'apiGroup', 'kind', 'name', 'namespace')
                                            for s in map(obj, array(body.get('subjects')))]}
    return {}


def select(event):
    ref = obj(event.get('objectRef'))
    resource, namespace = ref.get('resource'), ref.get('namespace')
    core = ref.get('apiGroup') in (None, '')
    verb = event.get('verb')
    if not isinstance(verb, str):
        return None
    user = strings(obj(event.get('user')), 'username')
    impersonated = strings(obj(event.get('impersonatedUser')), 'username')
    effective = impersonated.get('username', user.get('username'))
    uri = event.get('requestURI')
    policy_change = verb in {'delete', 'update', 'patch'} and (
        'audit-policy' in strings(ref, 'name').get('name', '')
        or isinstance(uri, str) and 'audit-policy' in uri.partition('?')[0])
    secret = core and resource == 'secrets' and verb in {'get', 'list'} and effective == MONITOR
    exec_request = (core and resource == 'pods' and ref.get('subresource') == 'exec'
                    and namespace == 'kube-system' and verb in {'get', 'create'})
    summarize = None
    if verb in WRITES:
        if core and resource == 'pods' and not ref.get('subresource'):
            summarize = privileged_flags
        elif resource == 'rolebindings' and ref.get('apiGroup') == 'rbac.authorization.k8s.io':
            summarize = admin_binding
    bodies = {}
    if summarize:
        for key in ('requestObject', 'responseObject'):
            sample = summarize(obj(event.get(key)))
            if sample:
                bodies[key] = sample
    if not (policy_change or secret or exec_request or bodies):
        return None
    record = strings(event, 'auditID', 'requestReceivedTimestamp', 'stageTimestamp', 'stage', 'verb')
    record['objectRef'] = strings(ref, 'apiGroup', 'resource', 'subresource', 'namespace', 'name')
    if user:
        record['user'] = user
    if impersonated:
        record['impersonatedUser'] = impersonated
    code = obj(event.get('responseStatus')).get('code')
    if type(code) is int:
        record['responseStatus'] = {'code': code}
    decision = obj(event.get('annotations')).get('authorization.k8s.io/decision')
    if decision in ('allow', 'forbid'):
        record['annotations'] = {'authorization.k8s.io/decision': decision}
    return record | bodies


def timestamp(record):
    for key in ('stageTimestamp', 'requestReceivedTimestamp'):
        if record.get(key):
            try:
                value = datetime.fromisoformat(record[key].replace('Z', '+00:00'))
                return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return datetime.min.replace(tzinfo=timezone.utc)


def extract(source):
    by_id = {}
    for line_no, raw in enumerate(source, 1):
        if not raw.strip():
            continue
        try:
            event = obj(json.loads(raw))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f'строка {line_no}: некорректный JSON') from exc
        ident, stage = event.get('auditID'), event.get('stage')
        if (event.get('apiVersion') != 'audit.k8s.io/v1' or event.get('kind') != 'Event'
                or not isinstance(ident, str) or not ident or not isinstance(stage, str)
                or stage not in STAGES):
            continue
        record = select(event)
        if record is not None:
            rank = STAGES[stage], timestamp(record)
            if ident not in by_id or rank > by_id[ident][0]:
                by_id[ident] = rank, record
    return sorted((record for _, record in by_id.values()), key=lambda r: (timestamp(r), r['auditID']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('audit_log', help='Kubernetes audit log in JSON Lines format')
    args = parser.parse_args()
    try:
        with open(args.audit_log, 'rb') as source:
            records = extract(source)
    except (OSError, ValueError) as exc:
        print(f'{args.audit_log}: {exc.strerror if isinstance(exc, OSError) else exc}', file=sys.stderr)
        return 1
    print(json.dumps(records, indent=2, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
