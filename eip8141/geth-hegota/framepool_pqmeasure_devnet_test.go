package framepool

// pq-measure: signed transactions for the live hegota-devnet-0 test (chain id
// 705632405 only). The key is read from PQM_KEYFILE (PRIVATE_KEY=0x...) and
// never printed. Writes raw transactions to PQM_OUT; sends nothing.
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

func TestPQMeasureDevnetTxs(t *testing.T) {
	keyFile := os.Getenv("PQM_KEYFILE")
	if keyFile == "" {
		t.Skip("PQM_KEYFILE not set")
	}
	chainID := big.NewInt(705632405)
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var hexKey string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "PRIVATE_KEY=") {
			hexKey = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(l, "PRIVATE_KEY=")), "0x")
		}
	}
	key, err := crypto.HexToECDSA(hexKey)
	if err != nil {
		t.Fatal("bad key")
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	if want := os.Getenv("PQM_EXPECT_ADDR"); !strings.EqualFold(want, sender.Hex()) {
		t.Fatalf("key address %s != expected %s", sender.Hex(), want)
	}
	runtime := hexutil.MustDecode(strings.TrimSpace(mustRead(t, os.Getenv("PQM_RUNTIME"))))
	f, _ := os.Open(os.Getenv("PQM_CASES"))
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	sc.Scan()
	first := strings.Fields(sc.Text())
	input := hexutil.MustDecode(first[2])

	var nonce0 uint64
	fmt.Sscan(os.Getenv("PQM_NONCE"), &nonce0)
	out, _ := os.Create(os.Getenv("PQM_OUT"))
	defer out.Close()
	tip, feeCap := big.NewInt(1_000_000_000), big.NewInt(20_000_000_000)

	// 1. Deploy the verifier: initcode copies the runtime and returns it. The
	// code deposit is state gas under EIP-8037 (eth_estimateGas: 3,795,068).
	n := len(runtime)
	init := []byte{0x61, byte(n >> 8), byte(n), 0x80, 0x60, 0x0a, 0x5f, 0x39, 0x5f, 0xf3}
	// PUSH2 n DUP1 PUSH1 10 PUSH0 CODECOPY(dest=0,off=10,len=n) PUSH0 RETURN(0,n)
	init = append(init, runtime...)
	if len(init[:10]) != 10 {
		t.Fatal("init")
	}
	deploy := types.MustSignNewTx(key, types.LatestSignerForChainID(chainID), &types.DynamicFeeTx{
		ChainID: chainID, Nonce: nonce0, GasTipCap: tip, GasFeeCap: feeCap, Gas: 4_500_000, Data: init,
	})
	verifier := crypto.CreateAddress(sender, nonce0)
	b, _ := deploy.MarshalBinary()
	fmt.Fprintf(out, "deploy nonce=%d verifier=%s hash=%s raw=%s\n", nonce0, verifier, deploy.Hash(), hexutil.Encode(b))

	signer := types.NewBogotaSigner(chainID)
	frameTx := func(nonce uint64, extra []types.Frame, sink common.Address) *types.Transaction {
		frames := append([]types.Frame{secp256k1ProofFrame(sender)}, extra...)
		frames = append(frames, verifyFrame(types.ApproveExecutionAndPayment),
			types.Frame{Mode: types.ModeSender, Target: &sink, GasLimits: types.Limits{Execution: 30_000}, Value: new(uint256.Int)})
		inner := &types.FrameTx{ChainID: uint256.MustFromBig(chainID), Sender: sender, Nonce: nonce, Frames: frames,
			Fees: types.Fees{MaxPriorityFeePerGas: uint256.MustFromBig(tip)}}
		maxGas, err := types.FrameTxMaxGas(inner.Frames, inner.Sender)
		if err != nil {
			t.Fatal(err)
		}
		inner.Fees.MaxFee = new(uint256.Int).Mul(uint256.MustFromBig(feeCap), uint256.NewInt(maxGas))
		signProofFrame(t, &inner.Frames[0], signer.Hash(types.NewTx(inner)), key)
		return types.NewTx(inner)
	}
	sink := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	// 2. Control: a frame tx with only the secp256k1 proof.
	ctl := frameTx(nonce0+1, nil, sink)
	b, _ = ctl.MarshalBinary()
	fmt.Fprintf(out, "control nonce=%d hash=%s raw=%s\n", nonce0+1, ctl.Hash(), hexutil.Encode(b))
	// 3. SLH-DSA proof frame, prefix budgets 100k, 300k and with a limit that covers the verifier.
	fixed := secp256k1ProofGas + verifyFrame(0).GasLimits.Execution
	for _, prefix := range []uint64{100_000, 300_000, 1_000_000 + fixed} {
		limit := prefix - fixed
		slh := types.Frame{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int), Data: input}
		tx := frameTx(nonce0+2, []types.Frame{slh}, sink)
		b, _ = tx.MarshalBinary()
		fmt.Fprintf(out, "slh prefix=%d limit=%d nonce=%d hash=%s raw=%s\n", prefix, limit, nonce0+2, tx.Hash(), hexutil.Encode(b))
	}
	fmt.Println("PQM devnet txs written for", sender.Hex(), "verifier", verifier.Hex())
}

func mustRead(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
