// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC6538Commitments} from "../src/ERC6538Commitments.sol";
import {IERC6538Commitments} from "../src/IERC6538Commitments.sol";

contract ERC6538CommitmentsTest is Test {
    ERC6538Commitments c;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    function setUp() public {
        c = new ERC6538Commitments();
    }

    function _meta(uint256 seed) internal pure returns (bytes memory m) {
        m = new bytes(1250);
        for (uint256 i; i < 1250; i++) {
            m[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i)))));
        }
    }

    function test_commitKeys_stores_keccak() public {
        bytes memory m = _meta(1);
        vm.prank(alice);
        c.commitKeys(3, m);
        assertEq(c.commitmentOf(alice, 3), keccak256(m));
        assertEq(c.commitmentOf(alice, 1), bytes32(0));
        assertEq(c.commitmentOf(bob, 3), bytes32(0));
    }

    function test_commitHash_stores_hash() public {
        bytes32 h = keccak256("x");
        vm.prank(bob);
        c.commitHash(3, h);
        assertEq(c.commitmentOf(bob, 3), h);
    }

    function test_overwrite() public {
        bytes memory m1 = _meta(1);
        bytes memory m2 = _meta(2);
        vm.startPrank(alice);
        c.commitKeys(3, m1);
        c.commitKeys(3, m2);
        assertEq(c.commitmentOf(alice, 3), keccak256(m2));
        c.commitHash(3, bytes32(uint256(7)));
        assertEq(c.commitmentOf(alice, 3), bytes32(uint256(7)));
        // other scheme untouched
        assertEq(c.commitmentOf(alice, 4), bytes32(0));
        vm.stopPrank();
    }

    function test_event_roundtrip_and_sender_check() public {
        bytes memory m = _meta(3);
        vm.recordLogs();
        vm.prank(alice);
        c.commitKeys(3, m);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        Vm.Log memory l = logs[0];
        assertEq(l.emitter, address(c));
        assertEq(l.topics[0], IERC6538Commitments.StealthMetaAddressCommitted.selector);
        assertEq(address(uint160(uint256(l.topics[1]))), alice);
        assertEq(uint256(l.topics[2]), 3);
        bytes memory logged = abi.decode(l.data, (bytes));
        assertEq(logged.length, 1250);
        assertEq(logged, m);
        // sender check: keccak of the log bytes equals the on-chain commitment and the indexed topic
        assertEq(keccak256(logged), c.commitmentOf(alice, 3));
        assertEq(l.topics[3], c.commitmentOf(alice, 3));
    }

    function test_commitHash_event_has_empty_bytes() public {
        bytes32 h = keccak256("elsewhere");
        vm.recordLogs();
        vm.prank(bob);
        c.commitHash(3, h);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[3], h);
        assertEq(abi.decode(logs[0].data, (bytes)).length, 0);
    }

    function testFuzz_roundtrip(uint256 scheme, bytes calldata meta) public {
        vm.recordLogs();
        vm.prank(alice);
        c.commitKeys(scheme, meta);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes memory logged = abi.decode(logs[0].data, (bytes));
        assertEq(keccak256(logged), c.commitmentOf(alice, scheme));
        assertEq(logs[0].topics[3], keccak256(meta));
    }

    function test_empty_bytes_commits_keccak_of_empty() public {
        vm.prank(alice);
        c.commitKeys(3, "");
        assertEq(c.commitmentOf(alice, 3), keccak256(""));
    }
}
