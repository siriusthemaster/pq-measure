// pq-measure (C-121): base gas and per-frame gas of EIP-8141 frame
// transactions, read from block receipts on the go-ethereum hegota-devnet-0
// branch. Not part of go-ethereum. Copy into core/ and run:
//
//	PQM_CASES=... PQM_RUNTIME=... PQM_OUT=receipts.json go test ./core -run TestPQMeasureBaseGas -v
//
// Every scenario is the only transaction of block 1 of a fresh chain built
// from the same genesis, so nonce and warm/cold state are identical across
// scenarios. The block is generated with GenerateChainWithGenesis (the block
// processing path) and then inserted into a fresh BlockChain, which re-executes
// and validates it. Throwaway test key only; nothing is signed for a network.
package core

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	pqmBGNoop   = common.HexToAddress("0xcafe")                                     // code: STOP
	pqmBGSink   = common.HexToAddress("0x000000000000000000000000000000000000bEEF") // empty account
	pqmBGP256   = common.HexToAddress("0x2560000000000000000000000000000000000256") // P-256 contract verifier, proof 128 B
	pqmBGP256x8 = common.HexToAddress("0x2560000000000000000000000000000000000264") // same, proof 136 B (8 B hash tail)
	pqmBGSlh    = common.HexToAddress("0x5100000000000000000000000000000000005100") // SLH-DSA-SHA2-128s adapter (PR 5)
	secpN, _    = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
)

// pqmP256Verifier is a contract verifier for a P-256 (secp256r1) signature
// checked with the P256VERIFY precompile (0x100, EIP-7951), one of the
// precompiles the pure context of a proof frame admits (ECRECOVER is not: it
// reads the signer's code under EIP-8151). Input: key (32) || msg (32) || r ||
// s || qx || qy (128) [|| 8 bytes]. msg || r || s || qx || qy is exactly the
// P256VERIFY input. It reverts unless calldatasize == size, keccak256(qx ||
// qy) == key and P256VERIFY returns 1. P256VERIFY accepts high s, so the
// verifier is malleable on purpose: (r, n-s) is a second valid proof of the
// same claim.
func pqmP256Verifier(size byte) []byte {
	code := []byte{
		0x36, 0x60, size, 0x14, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, // calldatasize == size or revert
		0x5b,                               // 0x0a
		0x60, 0xa0, 0x60, 0x20, 0x5f, 0x37, // mem[0:160] = msg r s qx qy
		0x60, 0x40, 0x60, 0x60, 0x20, 0x5f, 0x35, 0x14, 0x60, 0x1f, 0x57, 0x5f, 0x5f, 0xfd, // keccak(qx||qy) == key or revert
		0x5b,                                                                         // 0x1f
		0x60, 0x20, 0x60, 0xa0, 0x60, 0xa0, 0x5f, 0x61, 0x01, 0x00, 0x5a, 0xfa, 0x50, // staticcall P256VERIFY -> mem[160:192]
		0x60, 0xa0, 0x51, 0x60, 0x01, 0x14, 0x60, 0x39, 0x57, 0x5f, 0x5f, 0xfd, // result == 1 or revert
		0x5b, 0x00, // 0x39
	}
	if code[0x1f] != 0x5b || code[0x39] != 0x5b {
		panic("pqmP256Verifier layout")
	}
	return code
}

// Fixed P-256 test key and nonce (throwaway, derived from labels), so the
// signatures and hashes are reproducible.
var (
	pqmP256D = new(big.Int).SetBytes(crypto.Keccak256([]byte("pq-measure C-121 p256 test key")))
	pqmP256K = new(big.Int).SetBytes(crypto.Keccak256([]byte("pq-measure C-121 p256 test nonce")))
)

func pqmP256Pub() (qx, qy *big.Int) { return elliptic.P256().ScalarBaseMult(pqmP256D.Bytes()) }

func pqmP256Key() common.Hash {
	qx, qy := pqmP256Pub()
	return common.BytesToHash(crypto.Keccak256(common.LeftPadBytes(qx.Bytes(), 32), common.LeftPadBytes(qy.Bytes(), 32)))
}

// pqmP256Sign is textbook ECDSA over P-256 with the fixed nonce above.
func pqmP256Sign(h common.Hash) (r, s *big.Int) {
	c := elliptic.P256()
	n := c.Params().N
	kx, _ := c.ScalarBaseMult(pqmP256K.Bytes())
	r = new(big.Int).Mod(kx, n)
	s = new(big.Int).Mul(r, pqmP256D)
	s.Add(s, new(big.Int).SetBytes(h[:]))
	s.Mul(s, new(big.Int).ModInverse(pqmP256K, n))
	s.Mod(s, n)
	return r, s
}

type pqmBGFrameOut struct {
	Mode         uint64 `json:"mode"`
	Target       string `json:"target"`
	Limit        uint64 `json:"executionLimit"`
	DataLen      int    `json:"dataLen"`
	Status       uint64 `json:"status"`
	GasUsed      uint64 `json:"gasUsed"`
	StateGasUsed uint64 `json:"stateGasUsed"`
}

type pqmBGOut struct {
	Name            string          `json:"name"`
	Valid           bool            `json:"valid"`
	Error           string          `json:"error,omitempty"`
	TxType          uint8           `json:"txType"`
	TxBytes         int             `json:"txBytes"`
	SigHash         string          `json:"sigHash"`
	TxHash          string          `json:"txHash"`
	ReceiptTxHash   string          `json:"receiptTxHash,omitempty"`
	ReceiptGasUsed  uint64          `json:"receiptGasUsed"`
	Status          uint64          `json:"status"`
	IntrinsicCalc   uint64          `json:"intrinsicCalc"`
	FloorCalc       uint64          `json:"floorCalc"`
	CalldataCalc    uint64          `json:"calldataCalc"`
	FrameSum        uint64          `json:"frameGasSum"`
	Residual        uint64          `json:"residual"`
	Frames          []pqmBGFrameOut `json:"frames,omitempty"`
	Receipt         json.RawMessage `json:"receipt,omitempty"`
	BlockInsertedOK bool            `json:"blockInsertedOK"`
}

// pqmBGSecpProof returns a secp256k1 protocol proof frame for the sender with a
// zero message (the signature hash is substituted) and room for v r s.
func pqmBGSecpProof() types.Frame { return pqmBGSecpProofFor(senderAddr) }

func pqmBGSecpProofFor(sender common.Address) types.Frame {
	data := make([]byte, params.FrameTxClaimLength+65)
	copy(data[common.HashLength-common.AddressLength:], sender[:])
	return types.Frame{Mode: types.ModeProof, Target: &params.Secp256k1VerifierAddress,
		GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas},
		Value:     new(uint256.Int), Data: data}
}

func pqmBGContractProof(verifier common.Address, extra int, limit uint64) types.Frame {
	data := make([]byte, params.FrameTxClaimLength+128+extra)
	key := pqmP256Key()
	copy(data, key[:])
	qx, qy := pqmP256Pub()
	copy(data[params.FrameTxClaimLength+64:], common.LeftPadBytes(qx.Bytes(), 32))
	copy(data[params.FrameTxClaimLength+96:], common.LeftPadBytes(qy.Bytes(), 32))
	for i := 0; i < extra; i++ {
		data[params.FrameTxClaimLength+128+i] = byte(0xa0 + i) // stand-in for the 8 extra bytes of a 40 byte hash
	}
	return types.Frame{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: limit}, Value: new(uint256.Int), Data: data}
}

func pqmBGVerify() types.Frame {
	return types.Frame{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 50_000}, Value: new(uint256.Int)}
}

func pqmBGSender(to common.Address, value uint64) types.Frame {
	return types.Frame{Mode: types.ModeSender, Target: &to, GasLimits: types.Limits{Execution: 30_000}, Value: uint256.NewInt(value)}
}

// pqmBGSign signs the signature hash into the secp256k1 protocol proof frame
// and every P-256 contract proof frame (the hash commits to proof lengths
// only). highS lists the frame indexes whose signature is replaced by its
// high-s twin: (r, n-s, v^1) for secp256k1, (r, n-s) for P-256.
func pqmBGSign(t *testing.T, cfg *params.ChainConfig, frames []types.Frame, highS map[int]bool) (*types.Transaction, common.Hash) {
	return pqmBGSignWith(t, cfg.ChainID, senderKey, 0, 1e10, 2, frames, highS)
}

// pqmBGSignWith is pqmBGSign for any key, chain id, nonce and fee per gas.
// P-256 proof frames are recognized by their proof length (128 or 136 bytes).
func pqmBGSignWith(t *testing.T, chainID *big.Int, key *ecdsa.PrivateKey, nonce, feeCap, tip uint64, frames []types.Frame, highS map[int]bool) (*types.Transaction, common.Hash) {
	t.Helper()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	ftx := &types.FrameTx{ChainID: uint256.MustFromBig(chainID), Sender: sender, Nonce: nonce, Frames: frames}
	maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
	if err != nil {
		t.Fatal(err)
	}
	ftx.Fees = types.Fees{MaxFee: new(uint256.Int).Mul(uint256.NewInt(feeCap), uint256.NewInt(maxGas)), MaxPriorityFeePerGas: uint256.NewInt(tip)}
	sigHash := types.NewBogotaSigner(chainID).Hash(types.NewTx(ftx))
	sig, err := crypto.Sign(sigHash[:], key)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ftx.Frames {
		f := &ftx.Frames[i]
		if f.Mode != types.ModeProof {
			continue
		}
		proofLen := len(f.Data) - params.FrameTxClaimLength
		switch {
		case *f.Target == params.Secp256k1VerifierAddress:
			v, r, s := sig[64], sig[:32], sig[32:64]
			if highS[i] {
				hs := new(big.Int).Sub(secpN, new(big.Int).SetBytes(s))
				s = common.LeftPadBytes(hs.Bytes(), 32)
				v ^= 1
			}
			f.Data[params.FrameTxClaimLength] = v
			copy(f.Data[params.FrameTxClaimLength+1:], r)
			copy(f.Data[params.FrameTxClaimLength+33:], s)
		case proofLen == 128 || proofLen == 136:
			r, s := pqmP256Sign(sigHash)
			if highS[i] {
				s = new(big.Int).Sub(elliptic.P256().Params().N, s)
			}
			copy(f.Data[params.FrameTxClaimLength:], common.LeftPadBytes(r.Bytes(), 32))
			copy(f.Data[params.FrameTxClaimLength+32:], common.LeftPadBytes(s.Bytes(), 32))
		}
	}
	return types.NewTx(ftx), sigHash
}

func pqmBGLoadSlh(t *testing.T) (input, code []byte) {
	f, err := os.Open(os.Getenv("PQM_CASES"))
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) == 3 && p[1] == "1" {
			input = hexutil.MustDecode(p[2])
			break
		}
	}
	raw, err := os.ReadFile(os.Getenv("PQM_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	return input, hexutil.MustDecode(strings.TrimSpace(string(raw)))
}

// pqmBGRun puts tx alone into block 1 and returns its receipt (nil and the
// error if the block builder rejects it).
func pqmBGRun(t *testing.T, gspec *Genesis, tx *types.Transaction) (rec *types.Receipt, inserted bool, rerr error) {
	defer func() {
		if r := recover(); r != nil {
			rec, inserted, rerr = nil, false, fmt.Errorf("%v", r)
		}
	}()
	engine := beacon.New(ethash.NewFaker())
	_, blocks, receipts := GenerateChainWithGenesis(gspec, engine, 1, func(i int, b *BlockGen) {
		b.SetParentBeaconRoot(common.Hash{})
		b.AddTx(tx)
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), gspec, engine, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if _, err := chain.InsertChain(blocks); err != nil {
		return receipts[0][0], false, fmt.Errorf("insert: %v", err)
	}
	stored := chain.GetReceiptsByHash(blocks[0].Hash())
	return stored[0], true, nil
}

func TestPQMeasureBaseGas(t *testing.T) {
	cfg := bogotaConfig()
	alloc := SystemContractAllocs()
	alloc[senderAddr] = types.Account{Balance: new(big.Int).Mul(big.NewInt(1000), big.NewInt(params.Ether))}
	alloc[pqmBGNoop] = types.Account{Code: []byte{0x00}}
	alloc[pqmBGSink] = types.Account{Balance: big.NewInt(1)} // existing EOA, so a transfer creates no account
	alloc[pqmBGP256] = types.Account{Code: pqmP256Verifier(192)}
	alloc[pqmBGP256x8] = types.Account{Code: pqmP256Verifier(200)}
	slhInput, slhCode := pqmBGLoadSlh(t)
	if slhCode != nil {
		alloc[pqmBGSlh] = types.Account{Code: slhCode}
	}
	gspec := &Genesis{Config: cfg, Alloc: alloc, GasLimit: 30_000_000}

	type scen struct {
		name   string
		frames []types.Frame
		highS  map[int]bool
	}
	p256 := func(v common.Address, extra int) types.Frame { return pqmBGContractProof(v, extra, 20_000) }
	scens := []scen{
		{"frame_min_proof_verify", []types.Frame{pqmBGSecpProof(), pqmBGVerify()}, nil},
		{"frame_noop_k1", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_noop_k2", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_noop_k3", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_noop_k4", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_transfer_1wei_existing_eoa", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGSink, 1)}, nil},
		{"frame_p256_sighash32", []types.Frame{pqmBGSecpProof(), p256(pqmBGP256, 0), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_p256_sighash40_proxy", []types.Frame{pqmBGSecpProof(), p256(pqmBGP256x8, 8), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, nil},
		{"frame_p256_malleated_highs", []types.Frame{pqmBGSecpProof(), p256(pqmBGP256, 0), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, map[int]bool{1: true}},
		{"frame_secp_protocol_highs", []types.Frame{pqmBGSecpProof(), pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, map[int]bool{0: true}},
	}
	if slhInput != nil {
		slh := types.Frame{Mode: types.ModeProof, Target: &pqmBGSlh, GasLimits: types.Limits{Execution: 1_000_000}, Value: new(uint256.Int), Data: slhInput}
		scens = append(scens, scen{"frame_slh_dsa_pr5", []types.Frame{pqmBGSecpProof(), slh, pqmBGVerify(), pqmBGSender(pqmBGNoop, 0)}, nil})
	}

	var outs []pqmBGOut
	fmt.Printf("PQM FrameTxIntrinsicGas=%d FrameTxPerFrameGas=%d FrameTxFloorGasPerByte=%d Secp256k1VerifierGas=%d chainID=%v\n",
		params.FrameTxIntrinsicGas, params.FrameTxPerFrameGas, params.FrameTxFloorGasPerByte, params.Secp256k1VerifierGas, cfg.ChainID)

	// Legacy comparison: an EIP-1559 1 wei transfer from the same sender.
	{
		tx := types.MustSignNewTx(senderKey, types.LatestSigner(cfg), &types.DynamicFeeTx{ChainID: cfg.ChainID, Nonce: 0,
			GasTipCap: big.NewInt(2), GasFeeCap: big.NewInt(1e10), Gas: 100_000, To: &pqmBGSink, Value: big.NewInt(1)})
		rec, ins, err := pqmBGRun(t, gspec, tx)
		o := pqmBGOut{Name: "legacy_1559_transfer_1wei_existing_eoa", TxType: tx.Type(), TxHash: tx.Hash().Hex(), BlockInsertedOK: ins}
		b, _ := tx.MarshalBinary()
		o.TxBytes = len(b)
		if err != nil {
			o.Error = err.Error()
		} else {
			o.Valid, o.ReceiptGasUsed, o.Status, o.ReceiptTxHash = true, rec.GasUsed, rec.Status, rec.TxHash.Hex()
			o.Receipt, _ = json.Marshal(rec)
		}
		fmt.Printf("PQM %s valid=%v gasUsed=%d status=%d txBytes=%d err=%s\n", o.Name, o.Valid, o.ReceiptGasUsed, o.Status, o.TxBytes, o.Error)
		outs = append(outs, o)
	}
	for _, s := range scens {
		tx, sigHash := pqmBGSign(t, cfg, s.frames, s.highS)
		frames := tx.Frames()
		intrinsic, _ := types.FrameTxIntrinsicGas(frames, senderAddr)
		floor, _ := types.FrameTxFloorGas(frames)
		b, _ := tx.MarshalBinary()
		o := pqmBGOut{Name: s.name, TxType: tx.Type(), TxBytes: len(b), SigHash: sigHash.Hex(), TxHash: tx.Hash().Hex(),
			IntrinsicCalc: intrinsic, FloorCalc: floor,
			CalldataCalc: intrinsic - params.FrameTxIntrinsicGas - uint64(len(frames))*params.FrameTxPerFrameGas}
		rec, ins, err := pqmBGRun(t, gspec, tx)
		o.BlockInsertedOK = ins
		if err != nil {
			o.Error = err.Error()
		} else {
			o.Valid, o.ReceiptGasUsed, o.Status, o.ReceiptTxHash = true, rec.GasUsed, rec.Status, rec.TxHash.Hex()
			for i, fr := range rec.FrameReceipts {
				tgt := "sender"
				if frames[i].Target != nil {
					tgt = frames[i].Target.Hex()
				}
				o.Frames = append(o.Frames, pqmBGFrameOut{Mode: frames[i].Mode, Target: tgt, Limit: frames[i].GasLimits.Execution,
					DataLen: len(frames[i].Data), Status: fr.Status, GasUsed: fr.GasUsed, StateGasUsed: fr.StateGasUsed})
				o.FrameSum += fr.GasUsed + fr.StateGasUsed
			}
			o.Residual = o.ReceiptGasUsed - o.FrameSum
			o.Receipt, _ = json.Marshal(rec)
		}
		fg := ""
		for _, f := range o.Frames {
			fg += fmt.Sprintf("%d/", f.GasUsed)
		}
		fmt.Printf("PQM %s valid=%v status=%d nframes=%d gasUsed=%d frameGas=%s sum=%d residual=%d intrinsic=%d calldata=%d floor=%d txBytes=%d sigHash=%s txHash=%s receiptTxHash=%s inserted=%v err=%s\n",
			o.Name, o.Valid, o.Status, len(frames), o.ReceiptGasUsed, strings.TrimSuffix(fg, "/"), o.FrameSum, o.Residual, o.IntrinsicCalc, o.CalldataCalc, o.FloorCalc, o.TxBytes, o.SigHash, o.TxHash, o.ReceiptTxHash, o.BlockInsertedOK, o.Error)
		outs = append(outs, o)
	}
	if p := os.Getenv("PQM_OUT"); p != "" {
		j, _ := json.MarshalIndent(outs, "", " ")
		if err := os.WriteFile(p, j, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
