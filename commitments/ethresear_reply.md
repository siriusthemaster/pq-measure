I deployed the commitment contract on Sepolia, where Glamsterdam with EIP-8037 is active, and ran both calls live from fresh accounts. The numbers match the local projection in the post.

Contract (verified): [0x0201A0e95407A48c76825Ec0DB7626037553F954](https://sepolia.etherscan.io/address/0x0201A0e95407A48c76825Ec0DB7626037553F954#code)

| Call | gasUsed (live) | Post figure | Tx |
| --- | ---: | ---: | --- |
| `commitKeys(3, 1250 B)`, first write | 159,719 | 159,647 | [0x1b9e6f56...2805](https://sepolia.etherscan.io/tx/0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805) |
| `commitHash(3, h)`, first write | 128,581 | 128,581 | [0x47e1df76...8ac5](https://sepolia.etherscan.io/tx/0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5) |
| Deploy (via CREATE2 factory) | 1,284,961 | 1,281,103 | [0xa1004814...9fac](https://sepolia.etherscan.io/tx/0xa100481492d7a6e59e5688a8ac348ce5cecaf58e10fb92330c47773cb5469fac) |

The 1250 bytes in the `commitKeys` call are the real scheme 3 meta-address from the mainnet registration. The +72 gas is the calldata byte pattern. For comparison, `registerKeys` of the same bytes costs 4,563,569 under these rules, so the one-slot commitment is more than 28 times cheaper.

The sender check passes on the live log: keccak256 of the 1250 bytes in the event data equals both `commitmentOf(registrant, 3)` and the indexed commitment topic. Foundry tests cover commit, overwrite, read and the event round-trip.

The contract has the same logic as the sketch in the post (now implementing the interface), research code with no independent review. The verified source is on Etherscan at the link above, and the earlier sketch is in the [measurement gist](https://gist.github.com/siriusthemaster/832b39f8d582d12e127fc776ff47efaa).

Sirius
