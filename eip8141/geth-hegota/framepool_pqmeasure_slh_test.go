// pq-measure: EIP-8141 public mempool admission of a frame transaction whose
// PROOF frame uses an SLH-DSA-SHA2-128s contract verifier, on the
// go-ethereum hegota-devnet-0 framepool. Not part of go-ethereum. Copy into
// core/txpool/framepool/ and run:
//
//	PQM_CASES=... PQM_RUNTIME=... go test ./core/txpool/framepool -run TestPQMeasureSlhAdmission -v
package framepool

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

var pqmVerifier = common.HexToAddress("0x5100000000000000000000000000000000005100")

func TestPQMeasureSlhAdmission(t *testing.T) {
	f, err := os.Open(os.Getenv("PQM_CASES"))
	if err != nil {
		t.Skip("PQM_CASES not set")
	}
	defer f.Close()
	raw, err := os.ReadFile(os.Getenv("PQM_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	code := hexutil.MustDecode(strings.TrimSpace(string(raw)))
	type c struct {
		name  string
		valid bool
		input []byte
	}
	var cases []c
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) == 3 {
			cases = append(cases, c{p[0], p[1] == "1", hexutil.MustDecode(p[2])})
		}
	}
	fmt.Printf("PQM MaxVerifyGas=%d\n", MaxVerifyGas)
	// Prefix: secp256k1 proof (sender) | SLH proof | VERIFY sender (40k).
	fixed := secp256k1ProofGas + verifyFrame(0).GasLimits.Execution
	limits := []uint64{1_000_000}
	if MaxVerifyGas > fixed {
		limits = append([]uint64{MaxVerifyGas - fixed}, limits...)
	}
	for _, cs := range cases {
		for _, limit := range limits {
			pool, _, _ := setupFramePool(t, 64, func(sdb *state.StateDB) {
				sdb.SetCode(pqmVerifier, code, tracing.CodeChangeUnspecified)
			})
			tx := signedPoolTx(t, 1, 0, 0, 20, 1, nil, func(inner *types.FrameTx) {
				slh := types.Frame{Mode: types.ModeProof, Target: &pqmVerifier, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int), Data: cs.input}
				fr := append([]types.Frame{inner.Frames[0], slh}, inner.Frames[1:]...)
				inner.Frames = fr
			})
			err := pool.Add([]*types.Transaction{tx}, true)[0]
			verdict := "ACCEPTED"
			if err != nil {
				verdict = "REJECTED"
			}
			fmt.Printf("PQM pool cap=%d %s expect_valid=%v slh_proof_limit=%d prefix_exec=%d %s err=%v\n", MaxVerifyGas, cs.name, cs.valid, limit, limit+fixed, verdict, err)
		}
	}
}
