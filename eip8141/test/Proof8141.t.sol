// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;
import {Test, console, Vm} from "forge-std/Test.sol";
import {SlhProofVerifier8141} from "../src/SlhProofVerifier8141.sol";

contract Proof8141Test is Test {
    address v;
    function setUp() public { v = address(new SlhProofVerifier8141()); }
    function _ok(bytes memory cd, uint256 g) internal view returns (bool ok) { (ok,) = v.staticcall{gas: g}(cd); }

    function test_proofFrame() public {
        string memory path = "./cases8141.txt";
        for (uint256 i = 0; i < 38; ++i) {
            string[] memory p = vm.split(vm.readLine(path), " ");
            bool expected = keccak256(bytes(p[1])) == keccak256("1");
            bytes memory cd = vm.parseBytes(p[2]);
            (bool okBig,) = v.call{gas: 5_000_000}(cd);
            Vm.Gas memory lg = vm.lastCallGas();
            require(okBig == expected, "verdict");
            if (expected) {
                uint256 lo = 0; uint256 hi = 5_000_000;
                while (hi - lo > 1) { uint256 mid = (lo + hi) / 2; if (_ok(cd, mid)) hi = mid; else lo = mid; }
                require(_ok(cd, hi) && !_ok(cd, hi - 1), "boundary");
                console.log(string.concat("PROOF ", p[0], " 1 ", vm.toString(hi), " used ", vm.toString(lg.gasTotalUsed), " in97400 ", _ok(cd, 97_400) ? "1" : "0", " in297400 ", _ok(cd, 297_400) ? "1" : "0"));
            } else {
                console.log(string.concat("PROOF ", p[0], " 0 reject_used ", vm.toString(lg.gasTotalUsed)));
            }
        }
    }
}
