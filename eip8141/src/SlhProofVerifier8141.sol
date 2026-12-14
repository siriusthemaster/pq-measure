// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "./GlauxSlhVerifier.sol";

/// @notice EIP-8141 contract verifier shape for a PROOF frame: input is key || msg || proof,
/// key = 32-byte SLH-DSA-SHA2-128s public key, msg = 32-byte digest, proof = 7,856-byte signature.
/// Pure SLH-DSA with an empty context. The claim holds iff the call succeeds, so a bad proof reverts.
contract SlhProofVerifier8141 is GlauxSlhVerifier {
    fallback() external {
        if (msg.data.length != 7920) revert();
        bytes memory mp = abi.encodePacked(bytes2(0), msg.data[32:64]);
        if (!_verifyInternal(msg.data[0:32], mp, msg.data[64:7920])) revert();
    }
}
