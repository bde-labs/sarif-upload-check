import copy
import gzip
import io
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from sarif_upload_check import (Finding, InputError, check_document, check_gzip_size,
                                encode_pointer, load_sarif_bytes, split_automation_id)

ROOT = Path(__file__).resolve().parent.parent
MIN = json.loads((ROOT / 'samples/valid.json').read_text())


def complete():
    d = copy.deepcopy(MIN)
    rule = d['runs'][0]['tool']['driver']['rules'][0]
    for field in ('shortDescription', 'fullDescription', 'help'): rule[field] = {'text': 'description'}
    d['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region']['endLine'] = 1
    return d


def codes(doc, group=None):
    return [f.code for f in check_document(doc) if group is None or f.check == group]


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'sarif_upload_check', *args], cwd=ROOT, capture_output=True, text=True)


class CheckerTests(unittest.TestCase):
    def test_min_example_four_warnings(self):
        fs = check_document(MIN)
        self.assertEqual([f.code for f in fs], ['missing-rule-short-description', 'missing-rule-full-description', 'missing-rule-help', 'missing-region-end-line'])
        self.assertTrue(all(f.check == 'github-required' and f.severity == 'warning' for f in fs))

    def test_clean_doc_zero_findings(self):
        self.assertEqual(check_document(complete()), [])

    def test_spec_shape_version_invalid(self):
        for value in ('2.1', '', None):
            d = complete()
            if value is None: del d['version']
            else: d['version'] = value
            self.assertIn('invalid-version', codes(d, 'spec-shape'))
            self.assertNotIn('empty-required-string', codes(d, 'github-required'))

    def test_spec_shape_runs_missing_null_nonarray_empty(self):
        for val, expected in ((None, 'runs-null'), ({}, 'runs-not-array'), ([], None)):
            d = complete(); d['runs'] = val
            self.assertEqual(expected in codes(d) if expected else codes(d) == [], True)
        d = complete(); del d['runs']; self.assertIn('missing-runs', codes(d))
        d['runs'] = None; self.assertIn('spec allows null on a failed query', check_document(d)[0].message)

    def test_spec_shape_results_null_absent_nonarray_empty(self):
        d = complete(); run = d['runs'][0]
        run['results'] = None
        findings = check_document(d)
        self.assertEqual([(f.check, f.code, f.severity) for f in findings],
                         [('spec-shape', 'results-null', 'info')])
        from sarif_upload_check import FileReport
        from sarif_upload_check.__main__ import main
        report = FileReport('memory.json', 0, 10485760, findings)
        with patch('sys.argv', ['sarif_upload_check', 'memory.json']), \
             patch('sarif_upload_check.__main__.check_file', return_value=report), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(main(), 0)
        del run['results']; self.assertEqual(codes(d), ['results-absent', 'missing-results'])
        run['results'] = {}; self.assertIn('results-not-array', codes(d))
        run['results'] = []; self.assertEqual(codes(d), [])

    def test_spec_shape_tool_driver_rule_message(self):
        d = complete(); run = d['runs'][0]; del run['tool']
        self.assertTrue({'missing-tool', 'missing-driver', 'missing-driver-name'} <= set(codes(d)))
        d = complete(); del d['runs'][0]['tool']['driver']['rules'][0]['id']; self.assertIn('missing-rule-id', codes(d))
        d = complete(); result = d['runs'][0]['results'][0]; del result['message']; self.assertIn('missing-message', codes(d))
        result['message'] = {}; self.assertIn('empty-message', codes(d))
        result['message'] = {'id': 'M1'}; self.assertNotIn('empty-message', codes(d)); self.assertIn('missing-message-text', codes(d))
        d['runs'].append(1); d['runs'][0]['tool']['driver']['rules'].append(1); d['runs'][0]['results'].append(1)
        self.assertTrue({'run-not-object', 'rule-not-object', 'result-not-object'} <= set(codes(d)))

    def test_spec_shape_physical_location_and_region(self):
        d = complete(); loc = d['runs'][0]['results'][0]['locations'][0]
        for phys in ({}, {'uri': 'x'}):
            loc['physicalLocation'] = phys; self.assertIn('physical-location-missing-target', codes(d))
        loc['physicalLocation'] = {'address': {}}; self.assertNotIn('physical-location-missing-target', codes(d)); self.assertIn('missing-artifact-uri', codes(d))
        loc['physicalLocation'] = {'artifactLocation': {'uri': 'x'}, 'region': {}}
        self.assertIn('region-missing-anchor', codes(d))
        region = loc['physicalLocation']['region']
        for key in ('charOffset', 'byteOffset'):
            for value, valid in ((0, True), (-1, False), (True, False)):
                region.clear(); region[key] = value; self.assertEqual('invalid-' + key not in codes(d), valid)
        for key in ('startLine', 'startColumn', 'endLine', 'endColumn'):
            region.clear(); region[key] = 0; self.assertIn('invalid-' + key, codes(d))
        for value in (True, 1.0):
            region.clear(); region['startLine'] = value; self.assertIn('invalid-startLine', codes(d))
        region.update(startLine=5, endLine=2); self.assertIn('end-line-before-start-line', codes(d))

    def test_spec_shape_rule_index(self):
        d = complete(); r = d['runs'][0]['results'][0]
        for value in (-2, True, 1.0):
            r['ruleIndex'] = value; self.assertIn('invalid-rule-index', codes(d))
        r['ruleIndex'] = -1; self.assertNotIn('rule-index-id-mismatch', codes(d))
        r['ruleIndex'] = 1; self.assertIn('rule-index-out-of-range', codes(d))
        d['runs'][0]['tool']['driver']['rules'].append({'id': 'other'}); self.assertIn('rule-index-id-mismatch', codes(d))
        del d['runs'][0]['tool']['driver']['rules']; self.assertIn('rule-index-out-of-range', codes(d))

    def test_spec_shape_rule_index_extensions_and_hierarchical_ids(self):
        # Hierarchical result ruleIds may append exactly one component (SARIF 3.52.4).
        for rule_id, valid in (('SYN-001', True), ('SYN-001/subcase', True), ('SYN-001/a/b', False),
                               ('SYN-0012', False), ('SYN-001/', False), ('SYN-001//sub', False)):
            d = complete(); r = d['runs'][0]['results'][0]
            r['ruleIndex'] = 0; r['ruleId'] = rule_id
            self.assertEqual('rule-index-id-mismatch' not in codes(d), valid, rule_id)
        # Resolve ruleIndex against tool.extensions via index or guid (SARIF 3.27.6-3.27.7, 3.54.2-3).
        for tc in ({'index': 0}, {'guid': '11111111-2222-3333-4444-555555555555'}):
            d = complete(); tool = d['runs'][0]['tool']; r = d['runs'][0]['results'][0]
            tool['extensions'] = [{'name': 'ext-a', 'guid': '11111111-2222-3333-4444-555555555555',
                                   'rules': [{'id': 'EXT-001'}]}]
            r['ruleId'] = 'EXT-001/detail'; r['ruleIndex'] = 0; r['rule'] = {'toolComponent': tc, 'index': 0, 'id': 'EXT-001/detail'}
            self.assertEqual(check_document(d), [], tc)
        # Name-only toolComponent identifies driver, not extensions (SARIF 3.54.2-3).
        d = complete(); tool = d['runs'][0]['tool']; r = d['runs'][0]['results'][0]
        tool['extensions'] = [{'name': 'ext-a', 'rules': [{'id': 'EXT-001'}]}]
        r['ruleId'] = 'EXT-001'; r['ruleIndex'] = 0; r['rule'] = {'toolComponent': {'name': 'ext-a'}}
        self.assertIn('rule-index-id-mismatch', codes(d))
        r['ruleId'] = 'SYN-001'
        self.assertEqual(check_document(d), [])
        # Duplicated result-level and nested rule fields must match (SARIF 3.27.7).
        d = complete(); r = d['runs'][0]['results'][0]
        r['ruleId'] = 'SYN-001/a'; r['ruleIndex'] = 0; r['rule'] = {'id': 'SYN-001/b', 'index': 0}
        self.assertIn('rule-id-mismatch', codes(d))
        d = complete(); d['runs'][0]['tool']['driver']['rules'].append({'id': 'SYN-001'})
        r = d['runs'][0]['results'][0]; r['ruleId'] = 'SYN-001'; r['ruleIndex'] = 0; r['rule'] = {'id': 'SYN-001', 'index': 1}
        self.assertIn('rule-index-mismatch', codes(d))
        # Mismatch or out-of-range in the referenced extension is still reported.
        d = complete(); tool = d['runs'][0]['tool']; r = d['runs'][0]['results'][0]
        tool['extensions'] = [{'name': 'ext-a', 'rules': [{'id': 'EXT-001'}]}]
        r['ruleId'] = 'SYN-001'; r['ruleIndex'] = 0; r['rule'] = {'toolComponent': {'index': 0}}
        self.assertIn('rule-index-id-mismatch', codes(d))
        r['ruleIndex'] = 1
        self.assertIn('rule-index-out-of-range', codes(d))
        r['ruleIndex'] = 0; r['rule'] = {'toolComponent': {'index': 5}}
        self.assertIn('rule-index-out-of-range', codes(d))
        r['rule'] = {'toolComponent': {'guid': '00000000-0000-0000-0000-000000000000'}}
        self.assertIn('rule-index-out-of-range', codes(d))

    def test_missing_partial_fingerprints_is_non_fatal_warning(self):
        from sarif_upload_check import FileReport
        from sarif_upload_check.__main__ import main
        for mutate, expected_code in ((lambda r: r.pop('partialFingerprints'), 'missing-partial-fingerprints'),
                                      (lambda r: r.__setitem__('partialFingerprints', {}), 'empty-partial-fingerprints')):
            d = complete(); mutate(d['runs'][0]['results'][0])
            fs = check_document(d)
            self.assertEqual([(f.check, f.code, f.severity) for f in fs],
                             [('github-required', expected_code, 'warning')])
            report = FileReport('memory.json', 0, 10485760, fs)
            with patch('sys.argv', ['sarif_upload_check', 'memory.json']), \
                 patch('sarif_upload_check.__main__.check_file', return_value=report), \
                 patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(main(), 0)

    def test_spec_shape_level_fingerprints_invocations(self):
        d = complete(); r = d['runs'][0]['results'][0]
        for value in ('none', 'note', 'warning', 'error', 'critical'):
            r['level'] = value; self.assertEqual('invalid-level' in codes(d), value == 'critical')
        r['partialFingerprints'] = {'a': 1}; self.assertIn('partial-fingerprint-not-string', codes(d))
        d['runs'][0]['invocations'] = [{'workingDirectory': {'uri': 'file:///w'}}]
        self.assertIn('missing-execution-successful', codes(d))
        for value in (1, True):
            d['runs'][0]['invocations'][0]['executionSuccessful'] = value
            self.assertEqual('missing-execution-successful' in codes(d), value is not True)

    def test_github_required_empty_strings_and_containers(self):
        d = complete(); run = d['runs'][0]; rule = run['tool']['driver']['rules'][0]; result = run['results'][0]
        d['$schema'] = ''; run['tool']['driver']['name'] = ''; rule['id'] = ''
        for field in ('shortDescription', 'fullDescription', 'help'): rule[field]['text'] = ''
        result['message']['text'] = ''; result['partialFingerprints']['primaryLocationLineHash'] = ''
        result['locations'][0]['physicalLocation']['artifactLocation']['uri'] = ''
        self.assertEqual(codes(d, 'github-required').count('empty-required-string'), 9)
        del d['$schema']; result['partialFingerprints'] = {}; result['locations'] = []
        self.assertTrue({'missing-schema', 'empty-partial-fingerprints', 'empty-locations'} <= set(codes(d)))
        result['locations'] = [{}]; self.assertIn('missing-physical-location', codes(d))
        result['locations'] = [{'physicalLocation': {'artifactLocation': {'uri': 'x'}}}]
        region_findings = {(f.code, f.severity) for f in check_document(d) if f.check == 'github-required' and f.code.startswith('missing-region-')}
        self.assertEqual(region_findings, {
            ('missing-region-start-line', 'error'),
            ('missing-region-start-column', 'warning'),
            ('missing-region-end-column', 'warning'),
            ('missing-region-end-line', 'warning'),
        })

    def test_line_only_region_is_non_fatal_warning(self):
        from sarif_upload_check import FileReport
        from sarif_upload_check.__main__ import main
        d = complete()
        d['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region'] = {'startLine': 2}
        fs = check_document(d)
        self.assertEqual([(f.check, f.code, f.severity) for f in fs], [
            ('github-required', 'missing-region-start-column', 'warning'),
            ('github-required', 'missing-region-end-column', 'warning'),
            ('github-required', 'missing-region-end-line', 'warning'),
        ])
        report = FileReport('memory.json', 0, 10485760, fs)
        with patch('sys.argv', ['sarif_upload_check', 'memory.json']), \
             patch('sarif_upload_check.__main__.check_file', return_value=report), \
             patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(main(), 0)

    def test_limits_runs_results_rules_extensions(self):
        def lc(d): return codes(d, 'limits')
        for n in (20, 21): self.assertEqual('too-many-runs' in lc({'version':'2.1.0', 'runs':[{}]*n}), n > 20)
        d = complete(); run = d['runs'][0]; driver = run['tool']['driver']
        for n, expected in ((5000,None),(5001,'results-truncated'),(25000,'results-truncated'),(25001,'too-many-results')):
            run['results'] = [None]*n; found = lc(d); self.assertEqual([x for x in found if x in ('results-truncated','too-many-results')], [expected] if expected else [])
        run['results'] = []
        for n in (25000,25001):
            driver['rules'] = [None]*n; self.assertEqual('too-many-rules' in lc(d), n > 25000)
        driver['rules'] = []
        for n in (100,101):
            run['tool']['extensions'] = [None]*n; self.assertEqual('too-many-extensions' in lc(d), n > 100)

    def test_limits_rules_count_extension_rules_per_run(self):
        def limit_findings(d): return [(f.pointer, f.code) for f in check_document(d) if f.check == 'limits']
        d = complete(); tool = d['runs'][0]['tool']
        tool['driver']['rules'] = [None] * 20000
        tool['extensions'] = [{'name': 'ext-a', 'rules': [None] * 3000}, {'name': 'ext-b', 'rules': [None] * 2000}]
        self.assertNotIn('too-many-rules', [c for _, c in limit_findings(d)])
        tool['extensions'][1]['rules'].append(None)
        self.assertIn(('/runs/0/tool', 'too-many-rules'), limit_findings(d))
        # Extension rules alone, with no driver rules, also count.
        tool['driver']['rules'] = []; tool['extensions'] = [{'name': 'ext-a', 'rules': [None] * 25001}]
        self.assertIn(('/runs/0/tool', 'too-many-rules'), limit_findings(d))
        # A driver that is over by itself still reports at driver.rules, once.
        tool['driver']['rules'] = [None] * 25001
        self.assertEqual([p for p, c in limit_findings(d) if c == 'too-many-rules'], ['/runs/0/tool/driver/rules'])

    def test_limits_apply_to_extension_rule_fields(self):
        d = complete(); tool = d['runs'][0]['tool']
        tool['extensions'] = [{'name': 'ext-a', 'rules': [{'id': 'X1', 'name': 'n' * 256, 'properties': {'tags': ['t'] * 21}}]}]
        found = [(f.pointer, f.code) for f in check_document(d) if f.check == 'limits']
        self.assertIn(('/runs/0/tool/extensions/0/rules/0/name', 'rule-name-too-long'), found)
        self.assertIn(('/runs/0/tool/extensions/0/rules/0/properties/tags', 'too-many-tags'), found)

    def test_limits_thread_flows_locations_tags_text(self):
        d = complete(); rule = d['runs'][0]['tool']['driver']['rules'][0]; result = d['runs'][0]['results'][0]
        for n, expected in ((1000,None),(1001,'thread-flow-locations-truncated'),(10001,'too-many-thread-flow-locations')):
            result['codeFlows'] = [{'threadFlows':[{'locations':[None]*n}]}]; self.assertEqual([x for x in codes(d,'limits') if 'thread-flow' in x], [expected] if expected else [])
        del result['codeFlows']
        for n, expected in ((1,None),(100,'multiple-locations'),(101,'locations-truncated'),(1001,'too-many-locations')):
            result['locations'] = [None]*n; self.assertEqual([x for x in codes(d,'limits') if 'location' in x], [expected] if expected else [])
        for n, expected in ((10,None),(11,'tags-truncated'),(21,'too-many-tags')):
            rule['properties']['tags'] = [None]*n; self.assertEqual([x for x in codes(d,'limits') if 'tags' in x], [expected] if expected else [])
        for key, threshold, code in (('name',255,'rule-name-too-long'),('shortDescription',1024,'short-description-too-long'),('fullDescription',1024,'full-description-too-long')):
            for n in (threshold, threshold+1):
                if key == 'name': rule[key] = 'x'*n
                else: rule[key]['text'] = 'x'*n
                self.assertEqual(code in codes(d,'limits'), n > threshold)

    def test_limits_gzip_size_function(self):
        for n, expected in ((10000000,None),(10000001,'warning'),(10485760,'warning'),(10485761,'error')):
            self.assertEqual([f.severity for f in check_gzip_size(n)], [expected] if expected else [])
        self.assertFalse(check_gzip_size(10000000,10000000)); self.assertEqual(check_gzip_size(10000001,10000000)[0].severity,'error')
        with self.assertRaises(ValueError): check_gzip_size(1, 99)
    def test_paths_source_root_uri_rules(self):
        d = complete(); run = d['runs'][0]; artifact = run['results'][0]['locations'][0]['physicalLocation']['artifactLocation']
        for uri, expected in (('file:///github/workspace/src/main.go','maps to src/main.go'),('file:///tmp/go-build/tmp.go','stays absolute'),('file:///github/workspace2/a.go','stays absolute'),('file:///github/workspace/../tmp/a.go','stays absolute'),('https://example.com/a.c','upload is rejected'),('FILE:///github/workspace/src/main.go','maps to src/main.go')):
            artifact['uri'] = uri; fs = check_document(d, source_root='file:///github/workspace'); self.assertTrue(any(expected in f.message for f in fs))
        for uri, expected in (('file:///a.go','maps to a.go'),('file:///','stays absolute'),('file:////a','stays absolute')):
            artifact['uri'] = uri; self.assertTrue(any(expected in f.message for f in check_document(d, source_root='file:///')))
        for uri, expected in (('file:///a', 'stays absolute'), ('file:////a', 'maps to a'), ('file:////', 'stays absolute')):
            artifact['uri'] = uri; self.assertTrue(any(expected in f.message for f in check_document(d, source_root='file:////')))
        artifact['uri'] = 'file:///w/a'; run['invocations'] = [{'executionSuccessful': True, 'workingDirectory': {'uri':'file:///w'}}]
        self.assertIn('uri-maps-to-relative', codes(d)); run['invocations'][0]['workingDirectory']['uri'] = 'relative'
        self.assertNotIn('uri-maps-to-relative', codes(d)); self.assertIn('uri-maps-to-relative', [f.code for f in check_document(d, source_root='file:///w')])

    def test_paths_source_root_checks_non_primary_artifact_locations(self):
        d = complete()
        run = d['runs'][0]
        result = run['results'][0]
        result['locations'][0]['physicalLocation']['artifactLocation']['uri'] = 'src/main.py'
        result['relatedLocations'] = [{'physicalLocation': {'artifactLocation': {'uri': 'https://example.com/rel.py'}}}]
        result['codeFlows'] = [{'threadFlows': [{'locations': [{'location': {'physicalLocation': {'artifactLocation': {'uri': 'https://example.com/flow.py'}}}}]}]}]
        result['analysisTarget'] = {'uri': 'file:///workspace/src/target.py'}
        result['stacks'] = [{'frames': [{'location': {'physicalLocation': {'artifactLocation': {'uri': 'https://example.com/stack.py'}}}}]}]
        result['attachments'] = [{'artifactLocation': {'uri': 'https://example.com/attach.txt'}}]
        result['fixes'] = [{'artifactChanges': [{'artifactLocation': {'uri': 'https://example.com/fix.py'}}]}]
        run['artifacts'] = [{'location': {'uri': 'https://example.com/artifact.py'}}]
        fs = check_document(d, source_root='file:///workspace')
        by_pointer = {f.pointer: (f.code, f.severity, f.message) for f in fs if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer['/runs/0/artifacts/0/location/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/analysisTarget/uri'], ('uri-maps-to-relative', 'info', 'maps to src/target.py'))
        self.assertEqual(by_pointer['/runs/0/results/0/relatedLocations/0/physicalLocation/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/codeFlows/0/threadFlows/0/locations/0/location/physicalLocation/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/stacks/0/frames/0/location/physicalLocation/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/attachments/0/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/fixes/0/artifactChanges/0/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))

    def test_paths_source_root_resolves_original_uri_base_ids(self):
        d = complete()
        run = d['runs'][0]
        run['originalUriBaseIds'] = {
            'BAD': {'uri': 'https://example.com/'},
            'ROOT': {'uri': 'file:///workspace/'},
            'SRC': {'uri': 'src/', 'uriBaseId': 'ROOT'},
            'LOOP_A': {'uri': 'a/', 'uriBaseId': 'LOOP_B'},
            'LOOP_B': {'uri': 'b/', 'uriBaseId': 'LOOP_A'},
        }
        result = run['results'][0]
        result['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': 'src/a.py', 'uriBaseId': 'BAD'}
        result['relatedLocations'] = [
            {'physicalLocation': {'artifactLocation': {'uri': 'b.py', 'uriBaseId': 'SRC'}}},
            {'physicalLocation': {'artifactLocation': {'uri': 'x.py', 'uriBaseId': 'LOOP_A'}}},
            {'physicalLocation': {'artifactLocation': {'uriBaseId': 'BAD'}}},
        ]
        run['artifacts'] = [{'location': {'uri': 'art.py', 'uriBaseId': 'BAD'}}]
        fs = check_document(d, source_root='file:///workspace')
        by_pointer = {f.pointer: (f.code, f.severity, f.message) for f in fs if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/artifacts/0/location/uri'][:2], ('uri-scheme-mismatch', 'error'))
        self.assertEqual(by_pointer['/runs/0/results/0/relatedLocations/0/physicalLocation/artifactLocation/uri'], ('uri-maps-to-relative', 'info', 'maps to src/b.py'))
        self.assertNotIn('/runs/0/results/0/relatedLocations/1/physicalLocation/artifactLocation/uri', by_pointer)
        self.assertEqual(by_pointer['/runs/0/results/0/relatedLocations/2/physicalLocation/artifactLocation/uriBaseId'][:2], ('uri-scheme-mismatch', 'error'))

        # Absolute URI ignores uriBaseId per SARIF 2.1.0 §3.4.4.
        result['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': 'file:///workspace/ok.py', 'uriBaseId': 'BAD'}
        fs2 = check_document(d, source_root='file:///workspace')
        by_pointer2 = {f.pointer: (f.code, f.severity, f.message) for f in fs2 if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer2['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'], ('uri-maps-to-relative', 'info', 'maps to ok.py'))

        # workingDirectory also resolves through originalUriBaseIds when source_root is omitted.
        d3 = complete()
        d3['runs'][0]['originalUriBaseIds'] = {'WD': {'uri': 'file:///workspace/'}, 'BAD': {'uri': 'https://example.com/'}}
        d3['runs'][0]['invocations'] = [{'executionSuccessful': True, 'workingDirectory': {'uri': 'sub/', 'uriBaseId': 'WD'}}]
        d3['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': 'a.py', 'uriBaseId': 'BAD'}
        self.assertIn('uri-scheme-mismatch', codes(d3, 'paths-and-ids'))

    def test_paths_source_root_preserves_nonstandard_uri_schemes(self):
        d = complete()
        run = d['runs'][0]
        run['originalUriBaseIds'] = {
            'SSH': {'uri': 'ssh://example.com/source/'},
            'SSH_ROOT': {'uri': 'ssh://example.com'},
            'SSH_SUB': {'uri': 'nested/', 'uriBaseId': 'SSH'},
            'S3': {'uri': 's3://bucket/prefix/'},
            'CUSTOM': {'uri': 'custom+scheme://host/root/'},
            'OPAQUE': {'uri': 'urn:example:root/'},
        }
        result = run['results'][0]
        result['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': 'a.py', 'uriBaseId': 'SSH'}
        result['relatedLocations'] = [
            {'physicalLocation': {'artifactLocation': {'uri': 'b.py', 'uriBaseId': 'SSH_SUB'}}},
            {'physicalLocation': {'artifactLocation': {'uri': 'c.py', 'uriBaseId': 'S3'}}},
            {'physicalLocation': {'artifactLocation': {'uri': 'd.py', 'uriBaseId': 'CUSTOM'}}},
            {'physicalLocation': {'artifactLocation': {'uri': 'e.py', 'uriBaseId': 'OPAQUE'}}},
            {'physicalLocation': {'artifactLocation': {'uri': '//other.example/f.py', 'uriBaseId': 'SSH'}}},
        ]
        fs = check_document(d, source_root='file:///workspace')
        by_pointer = {f.pointer: (f.code, f.severity) for f in fs if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'], ('uri-scheme-mismatch', 'error'))
        for idx in range(5):
            self.assertEqual(by_pointer[f'/runs/0/results/0/relatedLocations/{idx}/physicalLocation/artifactLocation/uri'], ('uri-scheme-mismatch', 'error'))

        # Matching nonstandard scheme maps relative paths and handles dot segments / empty base paths.
        d2 = complete()
        d2['runs'][0]['originalUriBaseIds'] = {
            'SSH': {'uri': 'ssh://example.com/source/'},
            'SSH_ROOT': {'uri': 'ssh://example.com'},
        }
        r2 = d2['runs'][0]['results'][0]
        r2['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': 'sub/a.py', 'uriBaseId': 'SSH'}
        r2['relatedLocations'] = [
            {'physicalLocation': {'artifactLocation': {'uri': '../outside.py', 'uriBaseId': 'SSH'}}},
            {'physicalLocation': {'artifactLocation': {'uri': 'root.py', 'uriBaseId': 'SSH_ROOT'}}},
        ]
        fs2 = check_document(d2, source_root='ssh://example.com/source')
        by_pointer2 = {f.pointer: (f.code, f.message) for f in fs2 if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer2['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'], ('uri-maps-to-relative', 'maps to sub/a.py'))
        self.assertEqual(by_pointer2['/runs/0/results/0/relatedLocations/0/physicalLocation/artifactLocation/uri'], ('uri-stays-absolute', 'stays absolute'))
        fs3 = check_document(d2, source_root='ssh://example.com/')
        by_pointer3 = {f.pointer: (f.code, f.message) for f in fs3 if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer3['/runs/0/results/0/relatedLocations/1/physicalLocation/artifactLocation/uri'], ('uri-maps-to-relative', 'maps to root.py'))

        # Many short segments resolve in linear time without quadratic copying.
        d4 = complete()
        d4['runs'][0]['originalUriBaseIds'] = {'SSH': {'uri': 'ssh://example.com/source/'}}
        deep_rel = 'a/' * 20000 + '.././b/.'
        d4['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {'uri': deep_rel, 'uriBaseId': 'SSH'}
        fs4 = check_document(d4, source_root='file:///workspace')
        by_pointer4 = {f.pointer: (f.code, f.severity) for f in fs4 if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer4['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'], ('uri-scheme-mismatch', 'error'))

        # Deep acyclic originalUriBaseIds chains resolve iteratively without RecursionError, including via CLI --json.
        d5 = complete()
        depth = 1200
        bases = {'B0': {'uri': 'file:///workspace/'}}
        for idx in range(1, depth):
            bases[f'B{idx}'] = {'uri': 'sub/' if idx == 1 else '', 'uriBaseId': f'B{idx - 1}'}
        d5['runs'][0]['originalUriBaseIds'] = bases
        d5['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {
            'uri': 'deep.py',
            'uriBaseId': f'B{depth - 1}',
        }
        fs5 = check_document(d5, source_root='file:///workspace')
        by_pointer5 = {f.pointer: (f.code, f.message) for f in fs5 if f.check == 'paths-and-ids'}
        self.assertEqual(by_pointer5['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'],
                         ('uri-maps-to-relative', 'maps to sub/deep.py'))
        with tempfile.TemporaryDirectory() as tmp:
            deep_path = Path(tmp) / 'deep_bases.json'
            deep_path.write_text(json.dumps(d5), encoding='utf-8')
            res = cli('--json', '--source-root', 'file:///workspace', str(deep_path))
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            deep_findings = [f for f in payload['files'][0]['findings'] if f['code'] == 'uri-maps-to-relative']
            self.assertEqual(len(deep_findings), 1)
            self.assertEqual(deep_findings[0]['message'], 'maps to sub/deep.py')

        # Deep chain where every level adds a non-empty relative path segment resolves in linear time.
        d7 = complete()
        depth7 = 2000
        deep_rel_bases = {'B0': {'uri': 'file:///workspace/'}}
        for idx in range(1, depth7):
            deep_rel_bases[f'B{idx}'] = {'uri': f'd{idx}/', 'uriBaseId': f'B{idx - 1}'}
        d7['runs'][0]['originalUriBaseIds'] = deep_rel_bases
        d7['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {
            'uri': 'leaf.py',
            'uriBaseId': f'B{depth7 - 1}',
        }
        fs7 = check_document(d7, source_root='file:///workspace')
        by_pointer7 = {f.pointer: (f.code, f.message) for f in fs7 if f.check == 'paths-and-ids'}
        expected_rel = '/'.join(f'd{idx}' for idx in range(1, depth7)) + '/leaf.py'
        self.assertEqual(by_pointer7['/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri'],
                         ('uri-maps-to-relative', f'maps to {expected_rel}'))

        # Invalid deeper base falls back to valid outer relative URI, matching prior semantics.
        d6 = complete()
        d6['runs'][0]['originalUriBaseIds'] = {
            'BAD': {'uri': 123},
            'MID': {'uri': 'sub/', 'uriBaseId': 'BAD'},
        }
        d6['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {
            'uri': 'file.py',
            'uriBaseId': 'MID',
        }
        fs6 = check_document(d6, source_root='file:///workspace')
        self.assertFalse(any(f.check == 'paths-and-ids' and f.severity == 'error' for f in fs6))

    def test_paths_fingerprints_and_first_location_start_line(self):
        d = complete(); r = d['runs'][0]['results'][0]; fp = r['partialFingerprints']
        for value, bad in (('39fa2ee980eb94b0:1',False),('39fa2ee980eb94b0',True),('ZZ:1',True),('39fa2ee980eb94b0:1\n',True)):
            fp['primaryLocationLineHash'] = value; self.assertEqual('invalid-line-hash-shape' in codes(d), bad)
        fp['other'] = 'x'; del r['locations'][0]['physicalLocation']['region']['startLine']
        self.assertTrue({'unused-fingerprint-key','first-location-no-start-line'} <= set(codes(d)))

    def test_paths_security_severity(self):
        d = complete(); props = d['runs'][0]['tool']['driver']['rules'][0]['properties']
        for value, bad in (('0',False),('0.0',False),('9.8',False),('10',False),('10.1',True),(9.8,True),('1e1',True),('NaN',True),('-1',True),(' 9.8 ',True),('9_8',True)):
            props['security-severity'] = value; self.assertEqual(any(c.startswith('security-severity-') for c in codes(d)), bad)

    def test_paths_automation_details_split(self):
        for value, expected in (('my-analysis/tool1/2022-01-02',('my-analysis/tool1','2022-01-02')),('my-analysis/tool1/',('my-analysis/tool1','')),('my-analysis for tool1',('','my-analysis for tool1')),('',('',''))):
            self.assertEqual(split_automation_id(value), expected)
            d = complete(); d['runs'][0]['automationDetails'] = {'id':value}; self.assertIn('automation-id-split', codes(d))
        d['runs'][0]['automationDetails']['id'] = 3; self.assertIn('invalid-automation-id', codes(d))

    def test_json_pointer_escaping_and_single_line_sanitization(self):
        self.assertEqual(encode_pointer('a~/b'), '/a~0~1b')
        d = complete(); d['runs'][0]['results'][0]['partialFingerprints'] = {'a~/\n': 4}
        fs = check_document(d, filename='a\rb'); self.assertTrue(any('a~0~1' in f.pointer for f in fs))
        self.assertTrue(all('\n' not in f.format_text() and '\r' not in f.format_text() for f in fs))
        # Exercise a real UTF-8 stdout with an accepted escaped unpaired surrogate.
        script = r'''
import sys
from unittest.mock import patch
from sarif_upload_check import FileReport, check_document, load_sarif_bytes
from sarif_upload_check.__main__ import main
doc, size = load_sarif_bytes(b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"partialFingerprints":{"\\ud800":1}}]}]}')
report = FileReport('memory.json', size, 10485760, check_document(doc, filename='memory.json'))
with patch('sys.argv', ['sarif_upload_check', 'memory.json']), patch('sarif_upload_check.__main__.check_file', return_value=report):
    sys.exit(main())
'''
        result = subprocess.run([sys.executable, '-B', '-c', script], cwd=ROOT,
                                capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(any(r'/partialFingerprints/\ud800 spec-shape error:' in line
                            for line in result.stdout.splitlines()))
        self.assertIn('memory.json: ', result.stdout.splitlines()[-1])

    def test_strict_json_loader(self):
        for raw in (b'\xff',b'{',b'{"x":NaN}',b'{"x":Infinity}',b'{"x":-Infinity}',b'[]',b'"x"',b'null',b'\x1f\x8bnot-gzip'):
            with self.assertRaises(InputError): load_sarif_bytes(raw)
        with patch('sarif_upload_check.json.loads', side_effect=RecursionError('maximum recursion depth exceeded')):
            with self.assertRaises(InputError): load_sarif_bytes(b'{}')
        raw_json = json.dumps(complete()).encode('utf-8')
        doc, size = load_sarif_bytes(raw_json)
        self.assertEqual(doc['version'], '2.1.0')
        self.assertEqual(size, len(gzip.compress(raw_json, compresslevel=6, mtime=0)))
        gz_payload = gzip.compress(raw_json, compresslevel=1, mtime=12345)
        doc_gz, size_gz = load_sarif_bytes(gz_payload)
        self.assertEqual(doc_gz['version'], '2.1.0')
        self.assertEqual(size_gz, len(gz_payload))

    def test_cli_samples_and_json_mode(self):
        result = cli('samples/valid.json'); self.assertEqual(result.returncode, 0)
        expected = [f"samples/valid.json:/runs/0/tool/driver/rules/0/{field}/text github-required warning: missing rules[].{field}.text: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example" for field in ('shortDescription','fullDescription','help')]
        expected += ["samples/valid.json:/runs/0/results/0/locations/0/physicalLocation/region/endLine github-required warning: missing region.endLine: marked Required in GitHub's Supported properties table, but omitted in GitHub's minimum required properties example", 'samples/valid.json: 0 errors, 4 warnings, 0 info']
        self.assertEqual(result.stdout.splitlines(), expected)
        result = cli('--json','--mb','10000000','--source-root','file:///w','samples/valid.json'); self.assertEqual(result.returncode,0)
        data = json.loads(result.stdout); self.assertEqual(data['counts'], {'error':0,'warning':4,'info':0})
        findings = data['files'][0]['findings']
        self.assertEqual([f['code'] for f in findings], ['missing-rule-short-description',
            'missing-rule-full-description', 'missing-rule-help', 'missing-region-end-line'])
        self.assertEqual([f"{f['file']}:{f['pointer']} {f['check']} {f['severity']}: {f['message']}"
                          for f in findings], expected[:-1])
        self.assertEqual(cli('samples/fail.json').returncode,1)
        for path in ('samples/invalid.json','samples/array.json'):
            result = cli(path); self.assertEqual(result.returncode,2); self.assertEqual(result.stdout,'')

    def test_cli_missing_and_invalid_options(self):
        for args in ((),('--bogus',),('--j','samples/valid.json'),('--source-r','file:///w','samples/valid.json'),('--mb','999','samples/valid.json'),('--source-root','not-a-uri','samples/valid.json'),('no-such-file',),('.',),('samples/valid.json','samples/invalid.json')):
            result = cli(*args); self.assertEqual(result.returncode,2); self.assertEqual(result.stdout,''); self.assertTrue(result.stderr)
