// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// Sketch of a hash-commitment extension to ERC-6538. Research code with no independent review.
/// The registry stores keccak256(stealthMetaAddress) in one slot. The full bytes go
/// into the event (log data), so any node with the receipt can serve them, and any
/// other source (wallet server, ENS record, IPFS) can serve them too: the sender
/// checks keccak256(bytes) == commitmentOf(registrant, schemeId) before use.
contract ERC6538Commitments {
    event StealthMetaAddressCommitted(
        address indexed registrant, uint256 indexed schemeId, bytes32 indexed commitment, bytes stealthMetaAddress
    );

    mapping(address => mapping(uint256 => bytes32)) public commitmentOf;

    /// Commit and publish the bytes in the log.
    function commitKeys(uint256 schemeId, bytes calldata stealthMetaAddress) external {
        bytes32 c = keccak256(stealthMetaAddress);
        commitmentOf[msg.sender][schemeId] = c;
        emit StealthMetaAddressCommitted(msg.sender, schemeId, c, stealthMetaAddress);
    }

    /// Commit only; the bytes are published elsewhere.
    function commitHash(uint256 schemeId, bytes32 commitment) external {
        commitmentOf[msg.sender][schemeId] = commitment;
        emit StealthMetaAddressCommitted(msg.sender, schemeId, commitment, "");
    }
}
