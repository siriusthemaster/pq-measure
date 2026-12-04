// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;
import {Script, console} from "forge-std/Script.sol";
import {ERC6538Commitments} from "../src/ERC6538Commitments.sol";

/// Prints the CREATE2 address via the canonical Arachnid factory 0x4e59...956C.
contract Create2Addr is Script {
    address constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    function run() external pure {
        bytes32 salt = keccak256("ERC6538Commitments.v1");
        bytes memory init = type(ERC6538Commitments).creationCode;
        address a = address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), FACTORY, salt, keccak256(init))))));
        console.log("salt"); console.logBytes32(salt);
        console.log("address", a);
    }
}
