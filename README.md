# erc681-uri-check

Check synthetic Ethereum payment and contract-call URIs offline before using them in engineering workflows.

[![Checks](https://github.com/bde-labs/erc681-uri-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/erc681-uri-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/erc681-uri-check erc681-uri-check samples/clean.txt
pipx install git+https://github.com/bde-labs/erc681-uri-check
python3 -B -m erc681_uri_check samples/clean.txt
```

Run from the project checkout to use the bundled samples. Each file contains one URI per line; blank lines and comments are ignored. Use `-` for stdin, `--json` for structured output, and `--structure-only` to skip mixed-case checksum verification. Exit codes are 0 for success including warnings, 1 for validation errors, and 2 for usage or input errors.

## Examples

```text
$ python3 -B -m erc681_uri_check samples/clean.txt
OK files=1 uris=5 errors=0 warnings=0
```

```text
$ python3 -B -m erc681_uri_check samples/warnings.txt
samples/warnings.txt:2 WARN missing-chain-id: chain_id omitted; client active network applies
samples/warnings.txt:3 WARN redundant-gas-params: both gas and gasLimit are set to 21000
samples/warnings.txt:4 WARN ens-hex-lookalike: ENS name '0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed.eth' visually mimics a 0x hex address
OK files=1 uris=3 errors=0 warnings=3
```

```text
$ python3 -B -m erc681_uri_check samples/failing.txt
samples/failing.txt:2 ERROR eip55-checksum-mismatch: address 0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359 fails EIP-55 checksum (expected 0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359)
samples/failing.txt:3 ERROR fractional-number: parameter 'value' has fractional value '1.23e1'
samples/failing.txt:4 ERROR erc20-transfer-missing-param: ERC-20 /transfer call is missing required 'uint256' parameter
samples/failing.txt:4 ERROR erc20-transfer-nonzero-value: ERC-20 /transfer call attaches non-zero native ETH value=1000000000000000000
samples/failing.txt:5 ERROR abi-param-without-function: ABI parameter 'uint256' is not allowed without a '/<function_name>'
samples/failing.txt:5 ERROR conflicting-gas-params: conflicting gas=21000 and gasLimit=30000
samples/failing.txt:6 ERROR invalid-chain-id: invalid chain_id '0' (expected positive decimal integer)
samples/failing.txt:6 ERROR unknown-parameter-key: unknown parameter key 'foo'
samples/failing.txt:6 ERROR unknown-prefix: unsupported ERC-681 prefix 'swap-'
samples/failing.txt:6 ERROR unsupported-abi-type: complex ABI parameter type 'uint256[]' is not supported in ERC-681 URLs
FAIL files=1 uris=5 errors=10 warnings=0
```

## What it checks

The checker validates URI framing, addresses, EIP-55 checksums, chain IDs, parameters, exact integer values, elementary ABI types, and ERC-20 transfer requirements.

## Scope and non-goals

This is an offline engineering validator for synthetic inputs only. It is not a wallet or financial advice, and does not sign or broadcast transactions or query RPC or ENS. It supports ASCII and punycode ENS labels and warns about `0x` or 40-alphanumeric lookalikes; it does not implement the full ENSIP-15 or UTS-46 Unicode confusable tables. Hyphenated multi-label ENS names are accepted, while a token prefix before a hex address or a single-label target is rejected as unknown.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
