// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// Interface from the ethresear.ch post "Post-quantum stealth payments after Glamsterdam"
/// (https://ethresear.ch/t/26337). Same keying as ERC-6538. Sketch, not audited.
interface IERC6538Commitments {
    event StealthMetaAddressCommitted(
        address indexed registrant, uint256 indexed schemeId, bytes32 indexed commitment, bytes stealthMetaAddress
    );

    /// Stores keccak256(stealthMetaAddress) in one slot and emits the bytes in the log.
    function commitKeys(uint256 schemeId, bytes calldata stealthMetaAddress) external;

    /// Stores only the hash; the bytes are published elsewhere.
    function commitHash(uint256 schemeId, bytes32 commitment) external;

    function commitmentOf(address registrant, uint256 schemeId) external view returns (bytes32);
}
