// pq-measure: EIP-8141 consensus test of an SLH-DSA-SHA2-128s contract
// verifier in a PROOF frame, on the go-ethereum hegota-devnet-0 branch.
// Not part of go-ethereum. Copy into core/ and run:
//
//	PQM_CASES=... PQM_RUNTIME=... go test ./core -run TestPQMeasureSlhProofFrame -v
package core

import (
	"bufio"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

type pqmCase struct {
	name  string
	valid bool
	input []byte // key (32) || msg (32) || proof
}

func pqmLoad(t *testing.T) ([]pqmCase, []byte) {
	t.Helper()
	f, err := os.Open(os.Getenv("PQM_CASES"))
	if err != nil {
		t.Skip("PQM_CASES not set")
	}
	defer f.Close()
	var cases []pqmCase
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) != 3 {
			continue
		}
		cases = append(cases, pqmCase{p[0], p[1] == "1", hexutil.MustDecode(p[2])})
	}
	raw, err := os.ReadFile(os.Getenv("PQM_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	return cases, hexutil.MustDecode(strings.TrimSpace(string(raw)))
}

var pqmVerifier = common.HexToAddress("0x5100000000000000000000000000000000005100")

// pqmApply builds [secp256k1 proof (sender), SLH proof (contract verifier,
// limit), VERIFY sender approve both, SENDER noop] and applies it as a block
// would. It returns the error (nil when the transaction is valid) and the
// gas used.
func pqmApply(t *testing.T, c pqmCase, code []byte, limit uint64) (error, uint64) {
	target := common.HexToAddress("0xcafe")
	slh := types.Frame{Mode: types.ModeProof, Target: &pqmVerifier, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int), Data: c.input}
	tx := prefixTestTx(t, []types.Frame{slh, prefixVerifyFrame(), {Mode: types.ModeSender, Target: &target, GasLimits: types.Limits{Execution: 30_000}, Value: new(uint256.Int)}}, 10, 1)
	sdb := mkState(senderAlloc(types.GenesisAlloc{pqmVerifier: {Code: code, Balance: big.NewInt(0)}, target: {Code: []byte{0x00}, Balance: big.NewInt(0)}}))
	evm := prefixTestEVM(sdb, 5, 0)
	msg := prefixTestMessage(t, evm, tx)
	res, err := ApplyMessage(evm, msg, nil)
	if err != nil {
		return err, 0
	}
	return nil, res.UsedGas
}

func TestPQMeasureSlhProofFrame(t *testing.T) {
	cases, code := pqmLoad(t)
	fmt.Printf("PQM verifier code %d bytes, %d cases\n", len(code), len(cases))
	for _, c := range cases {
		for _, limit := range []uint64{100_000, 300_000, 1_000_000} {
			err, used := pqmApply(t, c, code, limit)
			verdict := "VALID"
			if err != nil {
				verdict = "INVALID"
			}
			fmt.Printf("PQM consensus %s expect_valid=%v proof_limit=%d %s tx_gas_used=%d err=%v\n", c.name, c.valid, limit, verdict, used, err)
		}
		if !c.valid {
			continue
		}
		// Smallest proof frame limit at which the block accepts the tx.
		lo, hi := uint64(1), uint64(2_000_000)
		if err, _ := pqmApply(t, c, code, hi); err != nil {
			t.Fatalf("%s invalid even at %d: %v", c.name, hi, err)
		}
		for lo < hi {
			mid := (lo + hi) / 2
			if err, _ := pqmApply(t, c, code, mid); err == nil {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		_, used := pqmApply(t, c, code, lo)
		errBelow, _ := pqmApply(t, c, code, lo-1)
		fmt.Printf("PQM minlimit %s min_proof_limit=%d tx_gas_used_at_min=%d below_err=%v\n", c.name, lo, used, errBelow)
	}
}
