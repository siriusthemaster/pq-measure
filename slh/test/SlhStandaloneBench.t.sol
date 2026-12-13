// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../vendor/GlauxSlhVerifier.sol";
import {ISlhDsaVerifier} from "../vendor/ISlhDsaVerifier.sol";

/// Independent run of the standalone glaux SLH-DSA-SHA2-128s verifier (glaux-eth/slh-dsa-verifier 38548a5) over
/// the pinned fips205-evm-bench corpus plus our own context-negative corpus (signed with noble post-quantum).
/// Local EVM only. Writes results/gas.csv (id, group, expected, got, gas).
contract SlhStandaloneBench is Test {
    ISlhDsaVerifier verifier;
    string json;

    function setUp() public {
        verifier = ISlhDsaVerifier(address(new GlauxSlhVerifier()));
        json = vm.readFile("corpus/corpus.json");
    }

    function test_runtimeSizeAndHash() public view {
        assertEq(address(verifier).code.length, 2058, "runtime size");
        console2.log("runtime keccak");
        console2.logBytes32(address(verifier).codehash);
    }

    function _s(uint256 i, string memory f) internal pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "].", f);
    }

    function _run(uint256 i) internal view returns (bool expected, bool ok, bool got, uint256 g) {
        bytes memory data = abi.encodeCall(
            ISlhDsaVerifier.verifyPure,
            (
                vm.parseJsonBytes(json, _s(i, "pk")),
                vm.parseJsonBytes(json, _s(i, "ctx")),
                vm.parseJsonBytes(json, _s(i, "message")),
                vm.parseJsonBytes(json, _s(i, "sig"))
            )
        );
        expected = vm.parseJsonBool(json, _s(i, "expected"));
        address v = address(verifier);
        uint256 g0 = gasleft();
        bytes memory ret;
        (ok, ret) = v.staticcall(data);
        g = g0 - gasleft();
        got = ok && ret.length == 32 && abi.decode(ret, (bool));
    }

    function test_corpus_verdictsAndGas() public {
        uint256 n = vm.parseJsonUint(json, ".counts.total");
        string memory csv = "results/gas.csv";
        vm.writeFile(csv, "id,group,expected,got,gas\n");
        uint256 wrong;
        for (uint256 i; i < n; ++i) {
            (bool expected, bool ok, bool got, uint256 g) = _run(i);
            string memory id = vm.parseJsonString(json, _s(i, "id"));
            if (got != expected) {
                ++wrong;
                console2.log("MISMATCH", id);
            }
            vm.writeLine(
                csv,
                string.concat(
                    id, ",", vm.parseJsonString(json, _s(i, "group")), ",", expected ? "true" : "false", ",",
                    got ? "true" : ok ? "false" : "revert", ",", vm.toString(g)
                )
            );
        }
        console2.log("cases", n, "mismatches", wrong);
        assertEq(wrong, 0);
    }
}
