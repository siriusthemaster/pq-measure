# KECCAKF1600 (EIP-8563 draft): independent test vector check (C-131)

Independent check of every test case in ethereum/EIPs PR 12961
(`EIPS/eip-8563.md`, opcode `KECCAKF1600` at `0x21`, 60 gas, in-place
200-byte buffer) at PR head commit `d98dc1a49cdfe568e8b43e833198f4d7e14d0f88`.

This folder is separate from `../keccakf1600/` (C-124). The permutation
and the opcode model here were written from FIPS 202 and from the
Specification section of the EIP, without opening `keccakf_ref.py` or
`vectors.md` of C-124. The comparison with C-124 was done only after
`results.md` was committed, and is recorded in `compare-c124.md`.

## Files

- `pr12961-test-cases.md`: the "Test Cases" section of the PR file, cut
  verbatim from `gh pr diff 12961 -R ethereum/EIPs` (read only). The
  expected values are parsed from this file, not retyped.
- `keccakf_fips202.py`: two Keccak-f[1600] implementations (bit level
  and 64-bit lane level). Rotation offsets and round constants are
  derived by FIPS 202 Algorithms 2 and 5, not typed in.
- `verify.py`: opcode model (EIP steps 1 to 4, unbounded integers, gas
  `60 + memory_expansion_cost`) and one printed line per PR case.
- `results.md`: generated table, own vectors (including `offset = 25`
  with surrounding bytes) and the gas and OOG table.
- `compare_c124.py`, `compare-c124.md`: comparison against C-124.

## Run

```bash
python3 verify.py             # exit 0 when every case matches
python3 verify.py --write     # also regenerate results.md
python3 verify.py --external  # also rerun cast and openssl for KECCAK256
python3 compare_c124.py       # compare own results with ../keccakf1600
```

Python 3 standard library only. `--external` needs `cast` (foundry) and
an `openssl` with `-keccak-256`.

## Scope and limits

- The permutation is checked three ways: two own implementations against
  each other, SHA3-256/384/512 and SHAKE128/256 built on it against
  Python `hashlib`, and a Keccak-256 sponge built on it against
  `cast keccak` and `openssl dgst -keccak-256`.
- Gas, MSIZE, OOG, stack underflow and the STATICCALL row are checked on
  a Python model of the EIP text. That shows the numbers in the PR are
  consistent with its own Specification. It does not show what any
  client does. Client runs are in `../keccakf1600/` (C-124).
- All gas figures are local model values from the EIP formula.
