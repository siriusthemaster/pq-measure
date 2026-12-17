// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// Copy into a clone of github.com/glaux-eth/slh-dsa-verifier (read only, tested at 72ab0f7) as test/GasFit.t.sol and
// put the output of cases.ts at test/vectors/acvp/pqm-cases.json (a path its foundry.toml already allows to read).
// run: forge test --match-contract GasFitTest -vv   (Osaka: FOUNDRY_CONFIG=foundry.osaka.toml forge test ...)
// Prints one line per case: name, verdict (1 accept, 0 reject), gas of the external verifyPure call. Local EVM only.

import {Test, console} from "forge-std/Test.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";

contract GasFitTest is Test {
    GlauxSlhVerifier private v;

    function setUp() public { v = new GlauxSlhVerifier(); }

    function test_gas_fit() public view {
        string memory j = vm.readFile("test/vectors/acvp/pqm-cases.json");
        uint256 n = vm.parseJsonUint(j, ".n");
        for (uint256 i = 0; i < n; i++) {
            string memory p = string.concat(".cases[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(j, string.concat(p, ".pk"));
            bytes memory m = vm.parseJsonBytes(j, string.concat(p, ".msg"));
            bytes memory sig = vm.parseJsonBytes(j, string.concat(p, ".sig"));
            uint256 g = gasleft();
            bool ok = v.verifyPure(pk, "", m, sig);
            uint256 used = g - gasleft();
            console.log(string.concat("GAS ", vm.parseJsonString(j, string.concat(p, ".name"))), ok ? 1 : 0, used);
        }
    }
}
