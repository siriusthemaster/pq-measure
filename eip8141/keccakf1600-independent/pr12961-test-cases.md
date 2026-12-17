## Test Cases

### Vector 1: All-zero state (`offset = 0`, `len(memory) = 0`, `MSIZE = 224`, gas = `81`)

Input: 200 bytes of `0x00`. Output (`memory[0 : 200]`):

```text
e7dde140798f25f18a47c033f9ccd584eea95aa61e2698d54d49806f304715bd
57d05362054e288bd46f8e7f2da497ffc44746a4a0e5fe90762e19d60cda5b8c
9c05191bf7a630ad64fc8fd0b75a933035d617233fa95aeb0321710d26e6a6a9
5f55cfdb167ca58126c84703cd31b8439f56a5111a2ff20161aed9215a63e505
f270c98cf2febe641166c47b95703661cb0ed04f555a7cb8c832cf1c8ae83e8c
14263aae22790c94e409c5a224f94118c26504e72635f5163ba1307fe944f675
49a2ec5c7bfff1ea
```

### Vector 2: Empty SHA3-256 block (`offset = 0`, `len(memory) = 160`, `MSIZE = 224`, gas = `66`)

Input: `B[0] = 0x06`, `B[135] = 0x80`, all other bytes `0x00`. Output (`memory[0 : 200]`; first 32 bytes equal `SHA3-256("")`):

```text
a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
5266beb7346bf3e26695ccca215987ff89bab376577bd9803b316afc55bdde28
cc8ee4f1193dac03e934e4c1ec3a1978791ee8af23a987c2331f6001e34a6821
5fe7099e467e2e28b8b682c2d21e7dd14e43afadd2e050f0b089a96afbf67553
1ef1fa3260b9c6c2b2a155f0d34d6863b2c28e988b3908d926d30b3e90103f91
1798474d6634fc3358de8f071a5c712b79973651927c0b145eebbdaaa7437385
e5707bfb0e6e1392
```

### Equivalence with `KECCAK256`

A Keccak-256 sponge implemented with `KECCAKF1600` (136-byte rate, `pad10*1` padding, reading the first 32 bytes of the final state) matches `KECCAK256` (`0x20`) across single- and multi-block inputs, including lengths 0, 135 (`0x81` 1-byte pad), 136 (2-block boundary), and 300 bytes.

### Edge cases

| Scenario | Pre-state | Expected result |
| --- | --- | --- |
| Stack underflow | Empty stack | Halt with stack underflow |
| Out-of-gas | `offset = 0`, `len = 0`, `gas = 80` (or `len = 224`, `gas = 59`) | Halt with OOG; memory unchanged |
| Word boundary | `offset = 24` vs. `25`, `len = 0` | `MSIZE = 224` (81 gas) vs. `256` (84 gas) |
| Adjacent bytes | `offset = 25`, `len = 256`, `0xFF` outside `[25, 225)` | Surrounding `0xFF` bytes unchanged |
| Overflow bounds | `offset` in `{2^64 - 200, 2^64, 2^256 - 231, 2^256 - 200, 2^256 - 1}` | Halt with OOG; memory unchanged |
| `STATICCALL` | `offset = 0`, `len = 0`, `gas >= 81` | Succeeds identically to Vector 1 |

