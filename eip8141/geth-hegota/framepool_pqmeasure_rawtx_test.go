package framepool

// pq-measure: build raw EIP-8141 frame txs for hegota-devnet-0 (chain id 705632405)
// from a throwaway, unfunded key. Prints hex only; sends nothing.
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
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

func TestPQMeasureRawDevnetTx(t *testing.T) {
	f, err := os.Open(os.Getenv("PQM_CASES"))
	if err != nil {
		t.Skip("PQM_CASES not set")
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	sc.Scan()
	p := strings.Fields(sc.Text()) // first valid case
	input := hexutil.MustDecode(p[2])
	chainID := big.NewInt(705632405)
	key, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	fmt.Printf("PQMRAW sender %s case %s\n", sender, p[0])
	for _, limit := range []uint64{56_900, 256_900, 1_000_000} {
		slh := types.Frame{Mode: types.ModeProof, Target: &pqmVerifier, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int), Data: input}
		frames := []types.Frame{secp256k1ProofFrame(sender), slh, verifyFrame(types.ApproveExecutionAndPayment)}
		inner := &types.FrameTx{ChainID: uint256.MustFromBig(chainID), Sender: sender, Frames: frames,
			Fees: types.Fees{MaxPriorityFeePerGas: uint256.NewInt(1_000_000_000)}}
		maxGas, err := types.FrameTxMaxGas(inner.Frames, inner.Sender)
		if err != nil {
			t.Fatal(err)
		}
		inner.Fees.MaxFee = new(uint256.Int).Mul(uint256.NewInt(10_000_000_000), uint256.NewInt(maxGas))
		signer := types.NewBogotaSigner(chainID)
		signProofFrame(t, &inner.Frames[0], signer.Hash(types.NewTx(inner)), key)
		tx := types.NewTx(inner)
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		_ = common.Address{}
		fmt.Printf("PQMRAW limit=%d prefix_exec=%d maxGas=%d hash=%s raw=%s\n", limit, limit+secp256k1ProofGas+40_000, maxGas, tx.Hash(), hexutil.Encode(raw))
	}
}
