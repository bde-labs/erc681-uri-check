from __future__ import annotations
import json
import unittest
from erc681_uri_check.cli import run_cli
from erc681_uri_check.engine import audit_uri
from erc681_uri_check.keccak import keccak256, eip55_checksum
from erc681_uri_check.model import MAX_BYTES

A = '0x89205a3a3b2a69de6dbf7f01ed13b2108b2c43e7'
BASE = 'ethereum:' + A + '@1'

class ValidatorTests(unittest.TestCase):
    def codes(self, uri, structure_only=False):
        return [f.code for f in audit_uri(uri, structure_only=structure_only)[1]]

    def test_keccak256_original_padding_not_nist_sha3(self):
        self.assertEqual(keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(keccak256(b'abc').hex(), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        for expected in ('0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
                         '0x5AEDA56215b167893e80B4fE645BA6d5Bab767DE',
                         '0x52908400098527886E0F7030069857D2E4169EE7'):
            self.assertEqual(eip55_checksum(expected.lower()), expected)

    def test_cli_missing_file_and_unknown_options_exit_2(self):
        for args in ([], ['--bogus'], ['--json','--json','-'], ['--structure-only','--structure-only','-'], ['-','-'], ['']):
            code, out, err = run_cli(args)
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err.startswith('usage error:'))

    def test_cli_unreadable_oversized_nul_and_non_utf8_exit_2(self):
        def bad(path):
            raise OSError('unreadable')
        for reader in (bad, lambda p: b'x'*(MAX_BYTES+1), lambda p: b'\0', lambda p: b'\xff'):
            code, out, err = run_cli(['x'], reader=reader)
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err.startswith('input error:'))

    def test_cli_stdin_and_comments_blank_lines_and_crlf(self):
        code, out, _ = run_cli(['--', '-'], stdin_text=' # hi\r\n\t\r\n'+BASE+'\r\n')
        self.assertEqual((code, out), (0, 'OK files=1 uris=1 errors=0 warnings=0\n'))
        self.assertEqual(run_cli(['-'], stdin_text='# comment')[:2],
                         (0, 'OK files=1 uris=0 errors=0 warnings=0\n'))
        self.assertEqual(run_cli(['--', '-file'], reader=lambda path: BASE)[:2],
                         (0, 'OK files=1 uris=1 errors=0 warnings=0\n'))

    def test_uri_character_allowlist_and_fragment_rejected(self):
        for uri in (' '+BASE, BASE+' ', BASE+' x', BASE+'\t', BASE+'\r', BASE+'#a', BASE+'é'):
            self.assertEqual(self.codes(uri), ['invalid-uri-char'])

    def test_scheme_case_insensitive_and_invalid_scheme(self):
        for scheme in ('ethereum', 'ETHEREUM', 'Ethereum'):
            self.assertEqual(self.codes(scheme+':'+A+'@1'), [])
        for uri in ('http://x', 'bitcoin:x', 'ethereum'):
            self.assertEqual(self.codes(uri), ['invalid-scheme'])

    def test_pay_prefix_unknown_prefix_and_hyphenated_ens(self):
        for target in ('pay-'+A, 'pay-my-dao.eth', 'my-dao.eth'):
            self.assertEqual(self.codes('ethereum:'+target+'@1'), [])
        for target in ('swap-'+A, 'PAY-'+A, 'pay-pay-'+A, 'pay-pay-vitalik.eth', 'foo-bar'):
            self.assertIn('unknown-prefix', self.codes('ethereum:'+target+'@1'))
        self.assertIn('invalid-address', self.codes('ethereum:pay-@1'))

    def test_chain_id_validation_and_missing_warning(self):
        for chain in ('1', '11155111', '18446744073709551615'):
            self.assertEqual(self.codes('ethereum:'+A+'@'+chain), [])
        for chain in ('0', '01', '', 'abc', '1@2', '18446744073709551616'):
            self.assertIn('invalid-chain-id', self.codes('ethereum:'+A+'@'+chain))
        self.assertEqual(self.codes('ethereum:'+A), ['missing-chain-id'])
        self.assertEqual(run_cli(['-'], stdin_text='ethereum:'+A)[0], 0)

    def test_function_name_percent_encoding_and_delimiters(self):
        for func in ('foo', '%E2%9C%93'):
            self.assertEqual(self.codes(BASE+'/'+func), [])
        for func, code in (('', 'empty-function-name'), ('a/b','invalid-function-name'), ('a@b','invalid-function-name'), ('a=b','invalid-function-name'), ('a&b','invalid-function-name'), ('%ZZ','invalid-percent-encoding'), ('%FF','invalid-function-name'), ('%0A','invalid-function-name')):
            self.assertIn(code, self.codes(BASE+'/'+func))

    def test_hex_address_case_variants_and_eip55_checksum(self):
        for address in (A, '0x'+A[2:].upper(), '0x'+'0'*40, '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359'):
            self.assertEqual(self.codes('ethereum:'+address+'@1'), [])
        self.assertIn('eip55-checksum-mismatch', self.codes('ethereum:0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359@1'))
        for address in ('0X'+A[2:], '0x123', '0x'+'a'*41, '0x'+'g'*40):
            self.assertIn('invalid-address', self.codes('ethereum:'+address+'@1'))

    def test_structure_only_skips_eip55_on_target_and_address_param(self):
        bad = '0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359'
        self.assertEqual(self.codes('ethereum:'+bad+'@1/f?address='+bad, True), [])
        self.assertIn('invalid-address', self.codes('ethereum:0x123@1', True))
        self.assertIn('invalid-address', self.codes(BASE+'/f?address=0x'+'g'*40, True))

    def test_ens_validation_and_hex_lookalike_warnings(self):
        for name in ('vitalik.eth', 'my-dao.eth', 'xn--bcher-kva.eth'):
            self.assertEqual(self.codes('ethereum:'+name+'@1'), [])
        for name in ('0xdeadbeef.eth', '0x89205a3a3b2a69de6dbf7f01ed13b2108b2c43g7.eth', 'a'*40+'.eth'):
            self.assertEqual(self.codes('ethereum:'+name+'@1'), ['ens-hex-lookalike'])
        for name in ('Alice.eth', '-alice.eth', 'alice-.eth', 'alice', 'a..eth', 'a.123'):
            self.assertIn('invalid-address', self.codes('ethereum:'+name+'@1'))

    def test_scientific_notation_exact_integer_precision_beyond_53_bits(self):
        for raw, expected in (('1.000000000000000001e18','1000000000000000001'), ('+0','0'), ('+100','100'), ('.5e1','5'), ('2.014E18','2014000000000000000')):
            payload = json.loads(run_cli(['--json','-'], stdin_text=BASE+'?value='+raw)[1])
            self.assertEqual(payload['records'][0]['params'][0]['normalized'], expected)

    def test_scientific_notation_invalid_fractional_and_dos_caps(self):
        for raw in ('', '+', '-', '.', '1.', 'e18', '1e', '1e-2', '1e+18'):
            self.assertIn('invalid-number', self.codes(BASE+'?value='+raw))
        for raw in ('1.5','1.23e1','1.0','-1.5'):
            self.assertIn('fractional-number', self.codes(BASE+'?value='+raw))
        for raw in ('1e101','-1e101','1e99999999','1'*101):
            self.assertIn('number-out-of-range', self.codes(BASE+'?value='+raw))

    def test_unsigned_negative_and_zero_rules(self):
        for key in ('value','gas','gasLimit','gasPrice','uint256'):
            for raw in ('-1','-0'):
                self.assertIn('negative-number', self.codes(BASE+'/f?'+key+'='+raw))
        for raw in ('0','0e18'):
            self.assertEqual(self.codes(BASE+'?value='+raw), [])
        self.assertEqual(self.codes(BASE+'/f?int256=-0'), [])
        result = json.loads(run_cli(['--json', '-'], stdin_text=BASE+'/f?int256=-0')[1])
        self.assertEqual(result['records'][0]['params'][0]['normalized'], '0')

    def test_query_framing_errors(self):
        for query, code in (('', 'empty-query'), ('a=1&&b=2','empty-parameter'), ('a=1&','empty-parameter'), ('a','malformed-parameter'), ('a=1?b','malformed-parameter'), ('=1','empty-parameter-key'), ('%ZZ=1','invalid-percent-encoding')):
            self.assertIn(code, self.codes(BASE+'?'+query))

    def test_reserved_duplicates_and_gas_synonyms(self):
        for key in ('value','gas','gasLimit','gasPrice'):
            self.assertIn('duplicate-reserved-param', self.codes(BASE+'?'+key+'=1&'+key+'=1'))
        self.assertIn('conflicting-gas-params', self.codes(BASE+'?gas=21000&gasLimit=30000'))
        self.assertIn('conflicting-gas-params', self.codes(BASE+'?gas=bad&gas=21000&gasLimit=30000'))
        self.assertIn('redundant-gas-params', self.codes(BASE+'?gas=21000&gasLimit=2.1e4'))

    def test_native_eth_rejects_abi_params(self):
        for key in ('uint256','address','bool'):
            self.assertIn('abi-param-without-function', self.codes(BASE+'?'+key+'=1'))
        self.assertIn('unsupported-abi-type', self.codes(BASE+'?uint256[]=1'))

    def test_erc20_transfer_required_params_and_nonzero_value(self):
        self.assertEqual(self.codes(BASE+'/transfer').count('erc20-transfer-missing-param'), 2)
        for query, missing in (('address='+A, 'uint256'), ('uint256=1', 'address'),
                               ('address='+A+'&uint=1', 'uint256')):
            findings = audit_uri(BASE+'/transfer?'+query)[1]
            missing_findings = [f for f in findings if f.code == 'erc20-transfer-missing-param']
            self.assertEqual(len(missing_findings), 1)
            self.assertIn("'"+missing+"'", missing_findings[0].message)
        self.assertIn('erc20-transfer-nonzero-value', self.codes(BASE+'/transfer?address='+A+'&uint256=1&value=1'))
        for raw in ('0','0e18'):
            self.assertEqual(self.codes(BASE+'/transfer?address='+A+'&uint256=1&value='+raw), [])
        self.assertEqual(
            self.codes(BASE+'/transfer?value=0&address='+A+'&gas=21000&uint256=1&gasPrice=1'),
            [],
        )
        for bad_query in (
            'uint256=1&address='+A,
            'address='+A+'&uint256=1&uint256=2',
            'address='+A+'&address='+A+'&uint256=1',
            'address='+A+'&uint256=1&bool=true',
            'address='+A+'&bool=true&uint256=1',
        ):
            self.assertEqual(self.codes(BASE+'/transfer?'+bad_query), ['erc20-transfer-invalid-signature'])
            self.assertEqual(run_cli(['-'], stdin_text=BASE+'/transfer?'+bad_query)[0], 1)

    def test_abi_uint_and_int_bit_width_bounds(self):
        for key, bits, signed in (('uint', 256, False), ('uint8', 8, False),
                                  ('uint256', 256, False), ('int', 256, True),
                                  ('int8', 8, True), ('int256', 256, True)):
            low = -(2**(bits-1)) if signed else 0
            high = 2**(bits-1)-1 if signed else 2**bits-1
            for value in (low, high):
                self.assertEqual(self.codes(BASE+'/f?'+key+'='+str(value)), [])
            for value in ((low-1, high+1) if signed else (high+1,)):
                self.assertIn('number-out-of-range', self.codes(BASE+'/f?'+key+'='+str(value)))

    def test_abi_bool_bytes_and_fixed_bytes_validation(self):
        for key, raw in (('bool','true'), ('bool','false'), ('bytes','0x'), ('bytes','0xdeadbeef'), ('bytes1','0xff'), ('bytes32','0x'+'ab'*32)):
            self.assertEqual(self.codes(BASE+'/f?'+key+'='+raw), [])
        for key, raw in (('bool','True'), ('bytes','0xf'), ('bytes1','0x'), ('bytes32','0X'+'ab'*32)):
            self.assertIn('invalid-abi-value', self.codes(BASE+'/f?'+key+'='+raw))

    def test_abi_string_percent_encoding_and_delimiters(self):
        for raw in ('','%20','%E2%9C%93','+'):
            self.assertEqual(self.codes(BASE+'/f?string='+raw), [])
        for raw, code in (('a=b','invalid-abi-value'), ('/','invalid-abi-value'), ('@','invalid-abi-value'), ('%ZZ','invalid-percent-encoding'), ('%FF','invalid-abi-value'), ('%0A','invalid-abi-value')):
            self.assertIn(code, self.codes(BASE+'/f?string='+raw))

    def test_abi_repeated_positional_keys_and_unsupported_vs_unknown_keys(self):
        uri = BASE+'/transferFrom?address='+A+'&uint256=1&address='+A+'&uint256=2'
        code, output, _ = run_cli(['--json', '-'], stdin_text=uri)
        self.assertEqual(code, 0)
        params = json.loads(output)['records'][0]['params']
        self.assertEqual(params, [
            {'key': 'address', 'raw': A, 'normalized': A},
            {'key': 'uint256', 'raw': '1', 'normalized': '1'},
            {'key': 'address', 'raw': A, 'normalized': A},
            {'key': 'uint256', 'raw': '2', 'normalized': '2'},
        ])
        for key in ('uint256[]','address[2]','tuple','(uint256,address)','fixed128x18','ufixed','function'):
            self.assertIn('unsupported-abi-type', self.codes(BASE+'/f?'+key+'=1'))
        for key in ('bytes0','bytes33','uint0','uint7','uint08','uint264','int0','int264','foo'):
            self.assertIn('unknown-parameter-key', self.codes(BASE+'/f?'+key+'=1'))

    def test_multi_file_deterministic_finding_sort_order(self):
        data = {'a': 'ethereum:'+A+'?foo=1\n', 'b': BASE+'?foo=1'}
        result = json.loads(run_cli(['--json','a','b'], reader=lambda p: data[p])[1])
        self.assertEqual([(f['file'],f['code']) for f in result['findings']], [('a','unknown-parameter-key'),('a','missing-chain-id'),('b','unknown-parameter-key')])
        for finding in result['findings']:
            self.assertEqual(set(finding), {'file', 'line', 'severity', 'code', 'message'})
        data = {'a': 'ethereum:'+A+'?z=1&a=1\n'+BASE+'?foo=1',
                'b': 'ethereum:'+A+'?foo=1'}
        findings = json.loads(run_cli(['--json','a','b'], reader=lambda p: data[p])[1])['findings']
        order = lambda f: (('a', 'b').index(f['file']), f['line'],
                           {'error': 0, 'warning': 1}[f['severity']], f['code'], f['message'])
        self.assertEqual(findings, sorted(findings, key=order))
        self.assertEqual([f['message'] for f in findings[:2]],
                         ["unknown parameter key 'a'", "unknown parameter key 'z'"])

    def test_json_output_schema_and_exact_normalized_values(self):
        result = json.loads(run_cli(['--json','samples/clean.txt'])[1])
        self.assertEqual(set(result), {'ok','files','uris','errors','warnings','records','findings'})
        self.assertEqual((result['ok'], result['files'], result['uris'], result['errors'],
                          result['warnings'], result['findings']), (True, 1, 5, 0, 0, []))
        for record in result['records']:
            self.assertEqual(set(record), {'file', 'line', 'uri', 'pay_prefix', 'target',
                                           'target_kind', 'chain_id', 'function_name', 'params', 'valid'})
            self.assertEqual(record['file'], 'samples/clean.txt')
            self.assertIsInstance(record['line'], int)
            self.assertIsInstance(record['uri'], str)
            self.assertIsInstance(record['pay_prefix'], bool)
            self.assertIn(record['target_kind'], ('hex', 'ens', None))
            self.assertIsInstance(record['target'], str)
            self.assertTrue(record['chain_id'] is None or isinstance(record['chain_id'], int))
            self.assertTrue(record['function_name'] is None or isinstance(record['function_name'], str))
            self.assertIsInstance(record['params'], list)
            self.assertIs(record['valid'], True)
            for param in record['params']:
                self.assertEqual(set(param), {'key', 'raw', 'normalized'})
        self.assertEqual(result['records'][1]['params'][0]['normalized'], '1000000000000000001')
        self.assertEqual([p['key'] for p in result['records'][4]['params'][:2]], ['address','address'])

    def test_bundled_samples_exact_outputs_and_exit_codes(self):
        self.assertEqual(run_cli(['samples/clean.txt'])[:2], (0, 'OK files=1 uris=5 errors=0 warnings=0\n'))
        self.assertEqual(run_cli(['samples/warnings.txt'])[:2], (0, "samples/warnings.txt:2 WARN missing-chain-id: chain_id omitted; client active network applies\nsamples/warnings.txt:3 WARN redundant-gas-params: both gas and gasLimit are set to 21000\nsamples/warnings.txt:4 WARN ens-hex-lookalike: ENS name '0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed.eth' visually mimics a 0x hex address\nOK files=1 uris=3 errors=0 warnings=3\n"))
        self.assertEqual(run_cli(['samples/failing.txt'])[:2], (1, "samples/failing.txt:2 ERROR eip55-checksum-mismatch: address 0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359 fails EIP-55 checksum (expected 0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359)\nsamples/failing.txt:3 ERROR fractional-number: parameter 'value' has fractional value '1.23e1'\nsamples/failing.txt:4 ERROR erc20-transfer-missing-param: ERC-20 /transfer call is missing required 'uint256' parameter\nsamples/failing.txt:4 ERROR erc20-transfer-nonzero-value: ERC-20 /transfer call attaches non-zero native ETH value=1000000000000000000\nsamples/failing.txt:5 ERROR abi-param-without-function: ABI parameter 'uint256' is not allowed without a '/<function_name>'\nsamples/failing.txt:5 ERROR conflicting-gas-params: conflicting gas=21000 and gasLimit=30000\nsamples/failing.txt:6 ERROR invalid-chain-id: invalid chain_id '0' (expected positive decimal integer)\nsamples/failing.txt:6 ERROR unknown-parameter-key: unknown parameter key 'foo'\nsamples/failing.txt:6 ERROR unknown-prefix: unsupported ERC-681 prefix 'swap-'\nsamples/failing.txt:6 ERROR unsupported-abi-type: complex ABI parameter type 'uint256[]' is not supported in ERC-681 URLs\nFAIL files=1 uris=5 errors=10 warnings=0\n"))

if __name__ == '__main__':
    unittest.main()
