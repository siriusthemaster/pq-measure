// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Copy into a clone of github.com/glaux-eth/slh-dsa-verifier (read only, tested at 72ab0f7) as test/GasCompare.t.sol,
// source the env.sh from env.ts, run: forge test --match-contract GasCompareTest -vv. Local forge EVM only, nothing is sent.

import {Test, console} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";

contract GasCompareTest is Test {
    GlauxSlhVerifier private v;

    function setUp() public { v = new GlauxSlhVerifier(); }

    function _gas(string memory name) internal view {
        bytes memory pk = vm.envBytes("PK");
        bytes memory m = vm.envBytes("MSG");
        bytes memory sig = vm.envBytes(name);
        uint256 g = gasleft();
        bool ok = v.verifyPure(pk, "", m, sig);
        uint256 used = g - gasleft();
        console.log(name, ok ? 1 : 0, used);
    }

    function test_gas() public view {
        _gas("SIG_VALID");
        _gas("SIG_RANDOM");
        _gas("SIG_GROUND");
        _gas("SIG_FLIP");
    }
}
