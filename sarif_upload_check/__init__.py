"""Offline checks for a limited set of SARIF upload properties."""
from __future__ import annotations

import gzip
import json
import posixpath
import re
import zlib
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class InputError(ValueError):
    """Input is not a UTF-8 JSON object."""


def encode_pointer(*segments: Any) -> str:
    return ''.join('/' + str(s).replace('~', '~0').replace('/', '~1') for s in segments)


def clean(value: str) -> str:
    return re.sub(r'[\x00-\x1f\x7f]', lambda m: f'\\x{ord(m.group()):02x}', value)


@dataclass
class Finding:
    file: str
    pointer: str
    check: str
    severity: str
    code: str
    message: str

    def format_text(self) -> str:
        return clean(f'{self.file}:{self.pointer} {self.check} {self.severity}: {self.message}')


@dataclass
class FileReport:
    file: str
    gzip_bytes: int
    mb_limit: int
    findings: list[Finding]

    @property
    def counts(self) -> dict[str, int]:
        return {s: sum(f.severity == s for f in self.findings) for s in ('error', 'warning', 'info')}

    def to_dict(self) -> dict[str, Any]:
        return {'file': self.file, 'gzip_bytes': self.gzip_bytes, 'mb_limit': self.mb_limit,
                'counts': self.counts, 'findings': [asdict(f) for f in self.findings]}

    def format_text(self) -> str:
        c = self.counts
        return '\n'.join([*(f.format_text() for f in self.findings),
                          clean(f'{self.file}: {c["error"]} errors, {c["warning"]} warnings, {c["info"]} info')])


def load_sarif_bytes(raw_bytes: bytes, label: str = '<memory>') -> tuple[dict[str, Any], int]:
    def reject(value: str) -> None:
        raise ValueError(f'invalid JSON constant {value}')
    try:
        if raw_bytes.startswith(b'\x1f\x8b'):
            payload = gzip.decompress(raw_bytes)
            gzip_bytes = len(raw_bytes)
        else:
            payload = raw_bytes
            gzip_bytes = len(gzip.compress(raw_bytes, compresslevel=6, mtime=0))
        doc = json.loads(payload.decode('utf-8'), parse_constant=reject)
        if not isinstance(doc, dict):
            raise ValueError('top-level JSON value must be an object')
    except (OSError, EOFError, zlib.error, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InputError(f'{label}: {exc}') from exc
    return doc, gzip_bytes


def split_automation_id(value: str) -> tuple[str, str]:
    head, sep, tail = value.rpartition('/')
    return (head, tail) if sep else ('', value)


def scheme(uri: Any) -> str | None:
    if not isinstance(uri, str) or re.search(r'[\x00-\x1f\x7f]', uri):
        return None
    match = re.match(r'\A([A-Za-z][A-Za-z0-9+.-]*):', uri)
    return match.group(1).lower() if match else None


def obj(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def arr(value: Any) -> list:
    return value if isinstance(value, list) else []


def integer(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def check_gzip_size(gzip_bytes: int, mb_limit: int = 10485760, filename: str = '<memory>') -> list[Finding]:
    if mb_limit not in (10000000, 10485760):
        raise ValueError('invalid mb_limit')
    if gzip_bytes > mb_limit:
        return [Finding(filename, '', 'limits', 'error', 'gzip-size-exceeded', 'compressed size exceeds the limit')]
    if gzip_bytes > 10000000:
        return [Finding(filename, '', 'limits', 'warning', 'gzip-size-ambiguous-mb', 'docs say 10 MB; 10,000,000 or 10,485,760 not stated')]
    return []


def _emitter(filename: str, findings: list[Finding], group: str):
    def emit(path: tuple, code: str, severity: str = 'error', message: str | None = None) -> None:
        findings.append(Finding(filename, encode_pointer(*path), group, severity, code, message or code.replace('-', ' ')))
    return emit


def _resolve_rule_component(tool: Any, result: dict[str, Any]) -> dict[str, Any] | None:
    driver = obj(obj(tool).get('driver'))
    rule_ref = result.get('rule')
    if not isinstance(rule_ref, dict) or 'toolComponent' not in rule_ref or rule_ref['toolComponent'] is None:
        return driver
    tc = rule_ref['toolComponent']
    if not isinstance(tc, dict):
        return None
    extensions = arr(obj(tool).get('extensions'))
    if 'index' in tc and tc['index'] != -1:
        tc_idx = tc['index']
        if integer(tc_idx, 0) and tc_idx < len(extensions) and isinstance(extensions[tc_idx], dict):
            return extensions[tc_idx]
        return None
    if tc.get('guid') is not None:
        tc_guid = tc['guid']
        if isinstance(tc_guid, str) and tc_guid:
            target_guid = tc_guid.lower()
            for component in (driver, *extensions):
                if isinstance(component, dict):
                    comp_guid = component.get('guid')
                    if isinstance(comp_guid, str) and comp_guid.lower() == target_guid:
                        return component
        return None
    # SARIF 2.1.0 §3.54.2-3: name is descriptive only; without index or guid, target is driver.
    return driver


def _rule_id_matches(descriptor_id: str, result_rule_id: str) -> bool:
    if result_rule_id == descriptor_id:
        return True
    if descriptor_id and not descriptor_id.endswith('/') and result_rule_id.startswith(descriptor_id + '/'):
        suffix = result_rule_id[len(descriptor_id) + 1:]
        return bool(suffix) and '/' not in suffix
    return False


def _check_spec_shape(doc: dict[str, Any], filename: str, findings: list[Finding]) -> None:
    emit = _emitter(filename, findings, 'spec-shape')
    runs = arr(doc.get('runs'))
    if doc.get('version') != '2.1.0': emit(('version',), 'invalid-version')
    if 'runs' not in doc: emit(('runs',), 'missing-runs')
    elif doc['runs'] is None: emit(('runs',), 'runs-null', message='spec allows null on a failed query; GitHub requires an array')
    elif not isinstance(doc['runs'], list): emit(('runs',), 'runs-not-array')
    for i, run in enumerate(runs):
        rp = ('runs', i)
        if not isinstance(run, dict):
            emit(rp, 'run-not-object'); continue
        tool = run.get('tool'); driver = obj(tool).get('driver')
        if not isinstance(tool, dict): emit(rp + ('tool',), 'missing-tool')
        if not isinstance(driver, dict): emit(rp + ('tool', 'driver'), 'missing-driver')
        driver = obj(driver); dp = rp + ('tool', 'driver')
        if not isinstance(driver.get('name'), str): emit(dp + ('name',), 'missing-driver-name')
        rules = driver.get('rules')
        if 'rules' in driver and not isinstance(rules, list): emit(dp + ('rules',), 'rules-not-array')
        for k, rule in enumerate(arr(rules)):
            p = dp + ('rules', k)
            if not isinstance(rule, dict): emit(p, 'rule-not-object'); continue
            if not isinstance(rule.get('id'), str): emit(p + ('id',), 'missing-rule-id')
            for field in ('shortDescription', 'fullDescription', 'help'):
                if field in rule:
                    if not isinstance(rule[field], dict): emit(p + (field,), 'invalid-rule-description')
                    elif 'text' in rule[field] and not isinstance(rule[field]['text'], str): emit(p + (field, 'text'), 'invalid-rule-description-text')
        if 'automationDetails' in run:
            a = run['automationDetails']; p = rp + ('automationDetails',)
            if not isinstance(a, dict): emit(p, 'invalid-automation-details')
            elif 'id' in a and not isinstance(a['id'], str): emit(p + ('id',), 'invalid-automation-id')
        if 'invocations' in run:
            inv = run['invocations']
            if not isinstance(inv, list): emit(rp + ('invocations',), 'invocations-not-array')
            for m, item in enumerate(arr(inv)):
                p = rp + ('invocations', m)
                if not isinstance(item, dict): emit(p, 'invocation-not-object')
                elif not isinstance(item.get('executionSuccessful'), bool): emit(p + ('executionSuccessful',), 'missing-execution-successful')
        results = run.get('results'); p = rp + ('results',)
        if 'results' not in run: emit(p, 'results-absent', 'info', 'absent defaults to null; a real scan must have results')
        elif results is None: emit(p, 'results-null', 'info', 'SARIF 2.1.0 section 3.14.23 requires null for a failed start; the OASIS schema types results as array only')
        elif not isinstance(results, list): emit(p, 'results-not-array')
        for j, result in enumerate(arr(results)):
            p = rp + ('results', j)
            if not isinstance(result, dict): emit(p, 'result-not-object'); continue
            message = result.get('message')
            if not isinstance(message, dict): emit(p + ('message',), 'missing-message')
            else:
                for key in ('text', 'id'):
                    if key in message and not isinstance(message[key], str): emit(p + ('message', key), 'invalid-message-' + key)
                if not any(isinstance(message.get(key), str) for key in ('text', 'id')): emit(p + ('message',), 'empty-message')
            rule_ref = result.get('rule')
            rule_ref_dict = rule_ref if isinstance(rule_ref, dict) else {}
            if isinstance(rule_ref, dict):
                if isinstance(result.get('ruleId'), str) and isinstance(rule_ref.get('id'), str) and result['ruleId'] != rule_ref['id']:
                    emit(p + ('rule', 'id'), 'rule-id-mismatch')
                if 'ruleIndex' in result and 'index' in rule_ref and integer(result['ruleIndex'], -1) and integer(rule_ref['index'], -1) and result['ruleIndex'] != rule_ref['index']:
                    emit(p + ('rule', 'index'), 'rule-index-mismatch')
            component = _resolve_rule_component(tool, result)
            target_rules = arr(component.get('rules')) if isinstance(component, dict) else []
            if 'ruleIndex' in result:
                idx = result['ruleIndex']; ip = p + ('ruleIndex',)
                expected_rule_id = result.get('ruleId') if isinstance(result.get('ruleId'), str) else rule_ref_dict.get('id')
                if not integer(idx, -1): emit(ip, 'invalid-rule-index')
                elif idx >= 0:
                    if idx >= len(target_rules): emit(ip, 'rule-index-out-of-range')
                    elif isinstance(obj(target_rules[idx]).get('id'), str) and isinstance(expected_rule_id, str) and not _rule_id_matches(obj(target_rules[idx])['id'], expected_rule_id): emit(ip, 'rule-index-id-mismatch')
            if isinstance(rule_ref, dict) and 'index' in rule_ref:
                idx = rule_ref['index']; ip = p + ('rule', 'index')
                expected_rule_id = rule_ref.get('id') if isinstance(rule_ref.get('id'), str) else result.get('ruleId')
                if not integer(idx, -1): emit(ip, 'invalid-rule-index')
                elif idx >= 0:
                    if idx >= len(target_rules): emit(ip, 'rule-index-out-of-range')
                    elif isinstance(obj(target_rules[idx]).get('id'), str) and isinstance(expected_rule_id, str) and not _rule_id_matches(obj(target_rules[idx])['id'], expected_rule_id): emit(ip, 'rule-index-id-mismatch')
            if 'level' in result and result['level'] not in ('none', 'note', 'warning', 'error'): emit(p + ('level',), 'invalid-level')
            if 'partialFingerprints' in result:
                fp = result['partialFingerprints']
                if not isinstance(fp, dict): emit(p + ('partialFingerprints',), 'partial-fingerprints-not-object')
                else:
                    for key in sorted(fp):
                        if not isinstance(fp[key], str): emit(p + ('partialFingerprints', key), 'partial-fingerprint-not-string')
            if 'locations' in result and not isinstance(result['locations'], list): emit(p + ('locations',), 'locations-not-array')
            for k, location in enumerate(arr(result.get('locations'))):
                lp = p + ('locations', k)
                if not isinstance(location, dict): emit(lp, 'location-not-object'); continue
                if 'physicalLocation' not in location: continue
                physical = location['physicalLocation']; pp = lp + ('physicalLocation',)
                if not isinstance(physical, dict): emit(pp, 'physical-location-not-object'); continue
                if 'artifactLocation' not in physical and 'address' not in physical: emit(pp, 'physical-location-missing-target', message='physical location needs artifactLocation or address' + ('; uri is directly under physicalLocation' if 'uri' in physical else ''))
                if 'artifactLocation' in physical:
                    a = physical['artifactLocation']
                    if not isinstance(a, dict): emit(pp + ('artifactLocation',), 'artifact-location-not-object')
                    elif 'uri' in a and not isinstance(a['uri'], str): emit(pp + ('artifactLocation', 'uri'), 'artifact-uri-not-string')
                if 'region' in physical:
                    region = physical['region']; rgp = pp + ('region',)
                    if not isinstance(region, dict): emit(rgp, 'region-not-object'); continue
                    if not any(x in region for x in ('startLine', 'charOffset', 'byteOffset')): emit(rgp, 'region-missing-anchor')
                    for key in ('charOffset', 'byteOffset', 'startLine', 'startColumn', 'endLine', 'endColumn'):
                        if key in region and not integer(region[key], 0 if key.endswith('Offset') else 1): emit(rgp + (key,), 'invalid-' + key)
                    start, end = region.get('startLine'), region.get('endLine')
                    if integer(start, 1) and integer(end, 1) and end < start: emit(rgp + ('endLine',), 'end-line-before-start-line', 'warning', 'accepted by the schema; the spec text read does not order them')


def _check_github_required(doc: dict[str, Any], filename: str, findings: list[Finding]) -> None:
    emit = _emitter(filename, findings, 'github-required')
    runs = arr(doc.get('runs'))
    if not isinstance(doc.get('$schema'), str): emit(('$schema',), 'missing-schema')
    elif doc['$schema'] == '': emit(('$schema',), 'empty-required-string')
    citation = "marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example"
    for i, run in enumerate(runs):
        if not isinstance(run, dict): continue
        rp = ('runs', i); driver = obj(obj(run.get('tool')).get('driver')); dp = rp + ('tool', 'driver')
        if driver.get('name') == '': emit(dp + ('name',), 'empty-required-string')
        for k, rule in enumerate(arr(driver.get('rules'))):
            if not isinstance(rule, dict): continue
            p = dp + ('rules', k)
            if rule.get('id') == '': emit(p + ('id',), 'empty-required-string')
            for field, code in (('shortDescription', 'short-description'), ('fullDescription', 'full-description'), ('help', 'help')):
                value = rule.get(field)
                if field not in rule or isinstance(value, dict) and 'text' not in value:
                    emit(p + (field, 'text'), 'missing-rule-' + code, 'warning', f'missing rules[].{field}.text: {citation}')
                elif isinstance(value, dict) and value.get('text') == '': emit(p + (field, 'text'), 'empty-required-string')
        if 'results' not in run: emit(rp + ('results',), 'missing-results')
        for j, result in enumerate(arr(run.get('results'))):
            if not isinstance(result, dict): continue
            p = rp + ('results', j); message = result.get('message')
            if isinstance(message, dict):
                if 'text' not in message: emit(p + ('message', 'text'), 'missing-message-text')
                elif message['text'] == '': emit(p + ('message', 'text'), 'empty-required-string')
            fp = result.get('partialFingerprints')
            if 'partialFingerprints' not in result:
                emit(p + ('partialFingerprints',), 'missing-partial-fingerprints', 'warning', 'missing partialFingerprints; upload-sarif generates primaryLocationLineHash when possible and direct API uploads still display alerts without fingerprints')
            elif isinstance(fp, dict):
                if not fp:
                    emit(p + ('partialFingerprints',), 'empty-partial-fingerprints', 'warning', 'empty partialFingerprints; upload-sarif generates primaryLocationLineHash when possible and direct API uploads still display alerts without fingerprints')
                for key in sorted(fp):
                    if fp[key] == '': emit(p + ('partialFingerprints', key), 'empty-required-string')
            locs = result.get('locations')
            if 'locations' not in result: emit(p + ('locations',), 'missing-locations')
            elif isinstance(locs, list) and not locs: emit(p + ('locations',), 'empty-locations')
            for k, loc in enumerate(arr(locs)):
                if not isinstance(loc, dict): continue
                pp = p + ('locations', k, 'physicalLocation')
                if 'physicalLocation' not in loc: emit(pp, 'missing-physical-location'); continue
                physical = loc['physicalLocation']
                if not isinstance(physical, dict): continue
                a = physical.get('artifactLocation'); ap = pp + ('artifactLocation', 'uri')
                if 'artifactLocation' not in physical or isinstance(a, dict) and 'uri' not in a: emit(ap, 'missing-artifact-uri')
                elif isinstance(a, dict) and a.get('uri') == '': emit(ap, 'empty-required-string')
                region = physical.get('region')
                if 'region' not in physical or isinstance(region, dict):
                    region = obj(region)
                    column_note = "optional for line-only regions; omitted in GitHub's all-supported-properties example"
                    for key, code, severity, message in (
                        ('startLine', 'start-line', 'error', None),
                        ('startColumn', 'start-column', 'warning', f'missing region.startColumn: {column_note}'),
                        ('endColumn', 'end-column', 'warning', f'missing region.endColumn: {column_note}'),
                        ('endLine', 'end-line', 'warning', f'missing region.endLine: {citation}'),
                    ):
                        if key not in region:
                            emit(pp + ('region', key), 'missing-region-' + code, severity, message)


def _check_limits(doc: dict[str, Any], filename: str, findings: list[Finding], gzip_bytes: int | None, mb_limit: int) -> None:
    emit = _emitter(filename, findings, 'limits')
    runs = arr(doc.get('runs'))
    if gzip_bytes is not None: findings.extend(check_gzip_size(gzip_bytes, mb_limit, filename))
    # Each row lists descending thresholds and the highest matching tier wins.
    limits = {
        'runs': [(20, 'error', 'too-many-runs', '')],
        'results': [(25000, 'error', 'too-many-results', ''), (5000, 'warning', 'results-truncated', 'only the top 5,000 are included')],
        'rules': [(25000, 'error', 'too-many-rules', '')],
        'extensions': [(100, 'error', 'too-many-extensions', '')],
        'tags': [(20, 'error', 'too-many-tags', ''), (10, 'warning', 'tags-truncated', 'only 10 are included')],
        'name': [(255, 'error', 'rule-name-too-long', '')],
        'shortDescription': [(1024, 'error', 'short-description-too-long', '')],
        'fullDescription': [(1024, 'error', 'full-description-too-long', '')],
        'flows': [(10000, 'error', 'too-many-thread-flow-locations', ''), (1000, 'warning', 'thread-flow-locations-truncated', 'only the top 1,000 are included')],
        'locations': [(1000, 'error', 'too-many-locations', ''), (100, 'warning', 'locations-truncated', ''), (1, 'info', 'multiple-locations', 'only the first location is used')],
    }
    def limit(kind: str, value: Any, path: tuple, count: int | None = None) -> None:
        if count is None:
            expected = str if kind in ('name', 'shortDescription', 'fullDescription') else list
            if not isinstance(value, expected): return
            count = len(value)
        for threshold, severity, code, message in limits[kind]:
            if count > threshold:
                emit(path, code, severity, message or None); break
    limit('runs', doc.get('runs'), ('runs',))
    for i, run in enumerate(runs):
        if not isinstance(run, dict): continue
        rp = ('runs', i); tool = obj(run.get('tool')); driver = obj(tool.get('driver')); dp = rp + ('tool', 'driver')
        limit('results', run.get('results'), rp + ('results',)); limit('extensions', tool.get('extensions'), rp + ('tool', 'extensions'))
        # The 25,000 rules limit is per run, so tool.extensions[].rules count
        # with tool.driver.rules. Report at the driver when it alone is over.
        components = [(dp, driver)] + [(rp + ('tool', 'extensions', e), obj(ext)) for e, ext in enumerate(arr(tool.get('extensions')))]
        driver_rules = len(arr(driver.get('rules')))
        run_rules = sum(len(arr(component.get('rules'))) for _, component in components)
        if driver_rules > 25000: limit('rules', None, dp + ('rules',), driver_rules)
        elif run_rules > 25000: emit(rp + ('tool',), 'too-many-rules', 'error', 'tool.driver.rules and tool.extensions[].rules together exceed 25,000 rules in this run')
        for cp, component in components:
            for k, rule in enumerate(arr(component.get('rules'))):
                if not isinstance(rule, dict): continue
                p = cp + ('rules', k)
                limit('tags', obj(rule.get('properties')).get('tags'), p + ('properties', 'tags'))
                limit('name', rule.get('name'), p + ('name',))
                for key in ('shortDescription', 'fullDescription'): limit(key, obj(rule.get(key)).get('text'), p + (key, 'text'))
        for j, result in enumerate(arr(run.get('results'))):
            if not isinstance(result, dict): continue
            p = rp + ('results', j)
            total = sum(len(arr(obj(tf).get('locations'))) for flow in arr(result.get('codeFlows')) for tf in arr(obj(flow).get('threadFlows')))
            limit('flows', None, p + ('codeFlows',), total)
            limit('locations', result.get('locations'), p + ('locations',))


def _check_artifact_uri(emit, root: str | None, root_scheme: str | None, uri: Any, up: tuple) -> None:
    uri_scheme = scheme(uri)
    if not root_scheme or not uri_scheme:
        return
    if uri_scheme != root_scheme:
        emit(up, 'uri-scheme-mismatch', message='URI scheme differs from source root; upload is rejected')
        return
    try:
        root_parts, uri_parts = urlsplit(root), urlsplit(uri)
        root_path, uri_path = posixpath.normpath(root_parts.path), posixpath.normpath(uri_parts.path)
        same_posix_root = root_path.startswith('//') == uri_path.startswith('//')
        prefix = root_path if root_path in ('/', '//') else root_path.rstrip('/') + '/'
        if root_parts.netloc.lower() == uri_parts.netloc.lower() and same_posix_root and uri_path.startswith(prefix) and uri_path != root_path:
            emit(up, 'uri-maps-to-relative', 'info', 'maps to ' + uri_path[len(prefix):])
        else:
            emit(up, 'uri-stays-absolute', 'info', 'stays absolute')
    except ValueError:
        emit(up, 'uri-stays-absolute', 'info', 'stays absolute')


_URI_REF_RE = re.compile(r'\A(?:([A-Za-z][A-Za-z0-9+.-]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\Z', re.DOTALL)


def _split_uri_ref(uri: str) -> tuple[str | None, str | None, str, str | None, str | None]:
    match = _URI_REF_RE.match(uri)
    if match is None:
        return None, None, uri, None, None
    raw_scheme, authority, path, query, fragment = match.groups()
    return raw_scheme.lower() if raw_scheme is not None else None, authority, path, query, fragment


def _remove_dot_segments_into(out: list[str], path: str) -> list[str]:
    n = len(path)
    pos = 0
    while pos < n:
        if path.startswith('../', pos):
            pos += 3
        elif path.startswith('./', pos):
            pos += 2
        elif path.startswith('/./', pos):
            pos += 2
        elif pos + 2 == n and path.startswith('/.', pos):
            out.append('/')
            break
        elif path.startswith('/../', pos):
            pos += 3
            if out:
                out.pop()
        elif pos + 3 == n and path.startswith('/..', pos):
            if out:
                out.pop()
            out.append('/')
            break
        elif (pos + 1 == n and path[pos] == '.') or (pos + 2 == n and path.startswith('..', pos)):
            break
        else:
            idx = path.find('/', pos + 1) if path[pos] == '/' else path.find('/', pos)
            if idx == -1:
                out.append(path[pos:])
                break
            out.append(path[pos:idx])
            pos = idx
    return out


def _remove_dot_segments(path: str) -> str:
    return ''.join(_remove_dot_segments_into([], path))


def _merge_paths(base_authority: str | None, base_path: str, ref_path: str) -> str:
    if base_authority is not None and base_path == '':
        return '/' + ref_path
    slash = base_path.rfind('/')
    if slash == -1:
        return ref_path
    return base_path[:slash + 1] + ref_path


def _format_uri(t_scheme: str | None, t_auth: str | None, t_path: str,
                t_query: str | None, t_frag: str | None) -> str:
    result: list[str] = []
    if t_scheme is not None:
        result.append(t_scheme + ':')
    if t_auth is not None:
        result.append('//' + t_auth)
    result.append(t_path)
    if t_query is not None:
        result.append('?' + t_query)
    if t_frag is not None:
        result.append('#' + t_frag)
    return ''.join(result)


def _join_uri_chain(base_uri: str, refs: list[str]) -> str:
    # RFC 3986 §5.2 scheme-agnostic resolution (urllib.parse.urljoin drops unknown schemes),
    # normalizing path segments incrementally so deep chains stay linear in total length.
    t_scheme, t_auth, raw_path, t_query, t_frag = _split_uri_ref(base_uri)
    segs: list[str] | None = None
    for ref_uri in refs:
        if not ref_uri:
            continue
        r_scheme, r_auth, r_path, r_query, r_frag = _split_uri_ref(ref_uri)
        if r_scheme is not None:
            t_scheme, t_auth, t_query = r_scheme, r_auth, r_query
            raw_path = None
            segs = _remove_dot_segments_into([], r_path)
        elif r_auth is not None:
            t_auth, t_query = r_auth, r_query
            raw_path = None
            segs = _remove_dot_segments_into([], r_path)
        elif r_path == '':
            if r_query is not None:
                t_query = r_query
        else:
            if r_path.startswith('/'):
                raw_path = None
                segs = _remove_dot_segments_into([], r_path)
            elif segs is None:
                assert raw_path is not None
                segs = _remove_dot_segments_into([], _merge_paths(t_auth, raw_path, r_path))
                raw_path = None
            else:
                if segs:
                    if segs[-1].startswith('/'):
                        segs.pop()
                        _remove_dot_segments_into(segs, '/' + r_path)
                    else:
                        segs.clear()
                        _remove_dot_segments_into(segs, r_path)
                elif t_auth is not None:
                    _remove_dot_segments_into(segs, '/' + r_path)
                else:
                    _remove_dot_segments_into(segs, r_path)
            t_query = r_query
        t_frag = r_frag
    final_path = raw_path if segs is None else ''.join(segs)
    return _format_uri(t_scheme, t_auth, final_path, t_query, t_frag)


def _join_uri(base_uri: str, ref_uri: str) -> str:
    return _join_uri_chain(base_uri, [ref_uri])


def _resolve_artifact_uri(artifact_location: Any, original_bases: dict[str, Any]) -> str | None:
    chain: list[str | None] = []
    seen: set[str] = set()
    current: Any = artifact_location
    resolved: str | None = None
    while True:
        loc = obj(current)
        uri = loc.get('uri')
        if uri is not None:
            if not isinstance(uri, str) or re.search(r'[\x00-\x1f\x7f]', uri):
                resolved = None
                break
            if scheme(uri) is not None:
                resolved = uri
                break
        base_id = loc.get('uriBaseId')
        if isinstance(base_id, str) and base_id and base_id not in seen and base_id in original_bases:
            chain.append(uri)
            seen.add(base_id)
            current = original_bases.get(base_id)
            continue
        resolved = uri if isinstance(uri, str) else None
        break
    refs: list[str] = []
    for uri in reversed(chain):
        if resolved is not None:
            if uri:
                refs.append(uri)
        elif isinstance(uri, str):
            resolved = uri
    if resolved is not None and refs:
        return _join_uri_chain(resolved, refs)
    return resolved


def _check_artifact_location(emit, root: str | None, root_scheme: str | None,
                             artifact_location: Any, loc_path: tuple, original_bases: dict[str, Any]) -> None:
    loc = obj(artifact_location)
    uri = _resolve_artifact_uri(loc, original_bases)
    if uri is None:
        return
    field = 'uri' if 'uri' in loc else 'uriBaseId'
    _check_artifact_uri(emit, root, root_scheme, uri, loc_path + (field,))


def _iter_result_artifact_locations(result: dict[str, Any], p: tuple):
    if 'analysisTarget' in result:
        yield p + ('analysisTarget',), result.get('analysisTarget')
    for field in ('locations', 'relatedLocations'):
        for k, loc in enumerate(arr(result.get(field))):
            yield p + (field, k, 'physicalLocation', 'artifactLocation'), obj(obj(loc).get('physicalLocation')).get('artifactLocation')
    for cf, flow in enumerate(arr(result.get('codeFlows'))):
        for tf, tflow in enumerate(arr(obj(flow).get('threadFlows'))):
            for tl, tloc in enumerate(arr(obj(tflow).get('locations'))):
                loc = obj(tloc).get('location')
                yield p + ('codeFlows', cf, 'threadFlows', tf, 'locations', tl, 'location', 'physicalLocation', 'artifactLocation'), obj(obj(loc).get('physicalLocation')).get('artifactLocation')
    for s, stack in enumerate(arr(result.get('stacks'))):
        for fr, frame in enumerate(arr(obj(stack).get('frames'))):
            loc = obj(frame).get('location')
            yield p + ('stacks', s, 'frames', fr, 'location', 'physicalLocation', 'artifactLocation'), obj(obj(loc).get('physicalLocation')).get('artifactLocation')
    for a, attachment in enumerate(arr(result.get('attachments'))):
        yield p + ('attachments', a, 'artifactLocation'), obj(attachment).get('artifactLocation')
    for fx, fix in enumerate(arr(result.get('fixes'))):
        for ac, change in enumerate(arr(obj(fix).get('artifactChanges'))):
            yield p + ('fixes', fx, 'artifactChanges', ac, 'artifactLocation'), obj(change).get('artifactLocation')


def _check_paths_and_ids(doc: dict[str, Any], filename: str, findings: list[Finding], source_root: str | None) -> None:
    emit = _emitter(filename, findings, 'paths-and-ids')
    runs = arr(doc.get('runs'))
    for i, run in enumerate(runs):
        if not isinstance(run, dict): continue
        rp = ('runs', i); driver = obj(obj(run.get('tool')).get('driver')); dp = rp + ('tool', 'driver')
        aid = obj(run.get('automationDetails')).get('id')
        if isinstance(aid, str):
            category, run_id = split_automation_id(aid)
            emit(rp + ('automationDetails', 'id'), 'automation-id-split', 'info', f'category: {category}; run id: {run_id}')
        for k, rule in enumerate(arr(driver.get('rules'))):
            properties = obj(obj(rule).get('properties'))
            if 'security-severity' not in properties: continue
            value = properties['security-severity']; p = dp + ('rules', k, 'properties', 'security-severity')
            if not isinstance(value, str): emit(p, 'security-severity-not-string', 'warning')
            elif not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', value): emit(p, 'security-severity-invalid', 'warning')
            elif not Decimal('0') <= Decimal(value) <= Decimal('10'): emit(p, 'security-severity-out-of-range', 'warning')
        original_bases = obj(run.get('originalUriBaseIds'))
        inv = arr(run.get('invocations'))
        root = source_root if source_root is not None else (_resolve_artifact_uri(obj(inv[0]).get('workingDirectory'), original_bases) if inv else None)
        root_scheme = scheme(root)
        for a, artifact in enumerate(arr(run.get('artifacts'))):
            _check_artifact_location(emit, root, root_scheme, obj(artifact).get('location'), rp + ('artifacts', a, 'location'), original_bases)
        for j, result in enumerate(arr(run.get('results'))):
            if not isinstance(result, dict): continue
            p = rp + ('results', j); fp = obj(result.get('partialFingerprints'))
            locs = arr(result.get('locations'))
            for loc_path, artifact_loc in _iter_result_artifact_locations(result, p):
                _check_artifact_location(emit, root, root_scheme, artifact_loc, loc_path, original_bases)
            for key in sorted(fp):
                value = fp[key]; fpp = p + ('partialFingerprints', key)
                if key == 'primaryLocationLineHash':
                    if isinstance(value, str) and value and not re.fullmatch(r'[0-9a-f]{1,16}:[1-9][0-9]*', value): emit(fpp, 'invalid-line-hash-shape', 'warning')
                else: emit(fpp, 'unused-fingerprint-key', 'info', 'only primaryLocationLineHash is used')
            if locs and isinstance(locs[0], dict):
                region = obj(obj(locs[0].get('physicalLocation')).get('region'))
                if 'startLine' not in region: emit(p + ('locations', 0), 'first-location-no-start-line', 'info', 'first location has no startLine; the codeql-action fingerprinting step skips it')


def check_document(doc: dict[str, Any], *, filename: str = '<memory>', gzip_bytes: int | None = None,
                   mb_limit: int = 10485760, source_root: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    check_gzip_size(0, mb_limit, filename)
    _check_spec_shape(doc, filename, findings)
    _check_github_required(doc, filename, findings)
    _check_limits(doc, filename, findings, gzip_bytes, mb_limit)
    _check_paths_and_ids(doc, filename, findings, source_root)
    return findings


def check_file(path: str | Path, *, mb_limit: int = 10485760, source_root: str | None = None) -> FileReport:
    label = str(path)
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise InputError(f'{label}: {exc}') from exc
    doc, size = load_sarif_bytes(raw, label)
    return FileReport(label, size, mb_limit, check_document(doc, filename=label, gzip_bytes=size, mb_limit=mb_limit, source_root=source_root))
