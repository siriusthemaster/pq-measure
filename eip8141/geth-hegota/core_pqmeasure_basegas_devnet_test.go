// pq-measure (C-121): signed transactions for the base gas cases on a
// hegota devnet. Not part of go-ethereum. Copy into core/ next to
// zz_pqmeasure_basegas_test.go and run with:
//
//	PQM_CHAIN_ID=705632405 PQM_KEYFILE=... PQM_EXPECT_ADDR=0x... PQM_NONCE=0 \
//	PQM_SINK=0x... PQM_OUT=txs.txt go test ./core -run TestPQMeasureBaseGasDevnetTxs -v
//
// Devnet keys only. The key file holds 0x<hex> or PRIVATE_KEY=0x<hex>; the
// key is never printed. Writes raw transactions to PQM_OUT, sends nothing.
// With PQM_FUNDER_KEYFILE, PQM_FUNDER_ADDR, PQM_FUNDER_NONCE and
// PQM_FUND_WEI it also writes one EIP-1559 transfer from the funder to the
// operator (first line).
package core

import (
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Chain ids this harness refuses: mainnet and public testnets or L2s.
var pqmDenyChainIDs = map[uint64]string{1: "mainnet", 10: "op", 56: "bsc", 137: "polygon", 8453: "base", 42161: "arbitrum",
	11155111: "sepolia", 17000: "holesky", 560048: "hoodi", 84532: "base-sepolia"}

func pqmLoadKey(t *testing.T, file, wantAddr string) (*ecdsa.PrivateKey, common.Address) {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("key file unreadable")
	}
	var hexKey string
	for _, l := range strings.Split(string(raw), "\n") {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "PRIVATE_KEY="))
		if l != "" {
			hexKey = strings.TrimPrefix(l, "0x")
			break
		}
	}
	key, err := crypto.HexToECDSA(hexKey)
	if err != nil {
		t.Fatal("bad key")
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	if !strings.EqualFold(wantAddr, addr.Hex()) {
		t.Fatalf("key address %s != expected %s", addr.Hex(), wantAddr)
	}
	return key, addr
}

func pqmEnvU64(t *testing.T, name string, def uint64) uint64 {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	var x uint64
	if _, err := fmt.Sscan(v, &x); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return x
}

// pqmInitCode returns initcode that copies runtime and returns it.
func pqmInitCode(runtime []byte) []byte {
	n := len(runtime)
	// PUSH2 n DUP1 PUSH1 10 PUSH0 CODECOPY PUSH0 RETURN
	return append([]byte{0x61, byte(n >> 8), byte(n), 0x80, 0x60, 0x0a, 0x5f, 0x39, 0x5f, 0xf3}, runtime...)
}

func TestPQMeasureBaseGasDevnetTxs(t *testing.T) {
	if os.Getenv("PQM_KEYFILE") == "" {
		t.Skip("PQM_KEYFILE not set")
	}
	cid := pqmEnvU64(t, "PQM_CHAIN_ID", 0)
	if cid == 0 {
		t.Fatal("PQM_CHAIN_ID must be set")
	}
	if name, bad := pqmDenyChainIDs[cid]; bad {
		t.Fatalf("refusing chain id %d (%s): devnet only", cid, name)
	}
	chainID := new(big.Int).SetUint64(cid)
	key, op := pqmLoadKey(t, os.Getenv("PQM_KEYFILE"), os.Getenv("PQM_EXPECT_ADDR"))
	sink := common.HexToAddress(os.Getenv("PQM_SINK")) // an existing EOA (no code)
	if sink == (common.Address{}) {
		t.Fatal("PQM_SINK must be set")
	}
	n0 := pqmEnvU64(t, "PQM_NONCE", 0)
	feeCap, tip := pqmEnvU64(t, "PQM_FEECAP", 2_000_000_000), pqmEnvU64(t, "PQM_TIP", 1_000_000_000)
	out, err := os.Create(os.Getenv("PQM_OUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	line := func(name, expect string, tx *types.Transaction, sigHash common.Hash) {
		b, _ := tx.MarshalBinary()
		fmt.Fprintf(out, "%s %s nonce=%d hash=%s sighash=%s raw=%s\n", name, expect, tx.Nonce(), tx.Hash(), sigHash, hexutil.Encode(b))
	}
	if f := os.Getenv("PQM_FUNDER_KEYFILE"); f != "" {
		fkey, _ := pqmLoadKey(t, f, os.Getenv("PQM_FUNDER_ADDR"))
		wei, ok := new(big.Int).SetString(os.Getenv("PQM_FUND_WEI"), 10)
		if !ok || wei.Cmp(new(big.Int).Mul(big.NewInt(5), big.NewInt(1e16))) > 0 {
			t.Fatal("PQM_FUND_WEI missing or above 0.05 ETH")
		}
		fund := types.MustSignNewTx(fkey, types.LatestSignerForChainID(chainID), &types.DynamicFeeTx{ChainID: chainID,
			Nonce: pqmEnvU64(t, "PQM_FUNDER_NONCE", 0), GasTipCap: new(big.Int).SetUint64(tip), GasFeeCap: new(big.Int).SetUint64(feeCap),
			Gas: 250_000, To: &op, Value: wei}) // a new account costs 183,600 state gas under EIP-8037 (eth_estimateGas 204,600)
		line("fund_operator", "include", fund, common.Hash{})
	}
	signer1559 := types.LatestSignerForChainID(chainID)
	deploy := func(nonce uint64, runtime []byte) (*types.Transaction, common.Address) {
		tx := types.MustSignNewTx(key, signer1559, &types.DynamicFeeTx{ChainID: chainID, Nonce: nonce,
			GasTipCap: new(big.Int).SetUint64(tip), GasFeeCap: new(big.Int).SetUint64(feeCap), Gas: 1_500_000, Data: pqmInitCode(runtime)})
		return tx, crypto.CreateAddress(op, nonce)
	}
	tx, stop := deploy(n0, []byte{0x00})
	line("deploy_stop", "include", tx, common.Hash{})
	tx, p256 := deploy(n0+1, pqmP256Verifier(192))
	line("deploy_p256_192", "include", tx, common.Hash{})
	tx, p256x8 := deploy(n0+2, pqmP256Verifier(200))
	line("deploy_p256_200", "include", tx, common.Hash{})
	tx = types.MustSignNewTx(key, signer1559, &types.DynamicFeeTx{ChainID: chainID, Nonce: n0 + 3,
		GasTipCap: new(big.Int).SetUint64(tip), GasFeeCap: new(big.Int).SetUint64(feeCap), Gas: 21_000, To: &sink, Value: big.NewInt(1)})
	line("legacy_1559_transfer_1wei_existing_eoa", "include", tx, common.Hash{})

	secp := func() types.Frame { return pqmBGSecpProofFor(op) }
	noop := func() types.Frame { return pqmBGSender(stop, 0) }
	p := func(v common.Address, extra int) types.Frame { return pqmBGContractProof(v, extra, 20_000) }
	type sc struct {
		name, expect string
		nonce        uint64
		frames       []types.Frame
		highS        map[int]bool
	}
	scs := []sc{
		// Sent first at nonce n0+4: the protocol verifier enforces low s, so this must be rejected.
		{"frame_secp_protocol_highs", "reject", n0 + 4, []types.Frame{secp(), pqmBGVerify()}, map[int]bool{0: true}},
		{"frame_min_proof_verify", "include", n0 + 4, []types.Frame{secp(), pqmBGVerify()}, nil},
		{"frame_noop_k1", "include", n0 + 5, []types.Frame{secp(), pqmBGVerify(), noop()}, nil},
		{"frame_noop_k2", "include", n0 + 6, []types.Frame{secp(), pqmBGVerify(), noop(), noop()}, nil},
		{"frame_noop_k3", "include", n0 + 7, []types.Frame{secp(), pqmBGVerify(), noop(), noop(), noop()}, nil},
		{"frame_noop_k4", "include", n0 + 8, []types.Frame{secp(), pqmBGVerify(), noop(), noop(), noop(), noop()}, nil},
		{"frame_transfer_1wei_existing_eoa", "include", n0 + 9, []types.Frame{secp(), pqmBGVerify(), pqmBGSender(sink, 1)}, nil},
		{"frame_p256_sighash32", "include", n0 + 10, []types.Frame{secp(), p(p256, 0), pqmBGVerify(), noop()}, nil},
		// Same signature hash as the line above, high-s P-256 proof: a second
		// valid encoding. Sent after the original is included.
		{"frame_p256_sighash32_malleated_twin", "after", n0 + 10, []types.Frame{secp(), p(p256, 0), pqmBGVerify(), noop()}, map[int]bool{1: true}},
		{"frame_p256_sighash40_proxy", "include", n0 + 11, []types.Frame{secp(), p(p256x8, 8), pqmBGVerify(), noop()}, nil},
		{"frame_p256_malleated_highs", "include", n0 + 12, []types.Frame{secp(), p(p256, 0), pqmBGVerify(), noop()}, map[int]bool{1: true}},
	}
	for _, s := range scs {
		tx, sigHash := pqmBGSignWith(t, chainID, key, s.nonce, feeCap, tip, s.frames, s.highS)
		line(s.name, s.expect, tx, sigHash)
	}
	fmt.Println("PQM devnet txs written for", op.Hex(), "chain", cid, "stop", stop.Hex(), "p256", p256.Hex(), "p256x8", p256x8.Hex())
}
