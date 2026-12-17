// pq-measure C-126: sweep an ERC-5564 (scheme 1) stealth address in one
// EIP-8141 frame transaction, on the go-ethereum hegota-devnet-0 branch.
// Not part of go-ethereum. run.sh copies this file into the pinned geth tree
// (cmd/pqmsweep) and builds it there.
//
// Keys come from fixed seeds (test keys only, see deriveAll). Nothing here
// touches mainnet: the chain id guard allows only a local geth --dev chain
// (1337), hegota-devnet-0 (705632405) and, once it is published, the
// hegota-devnet-1 chain id given in HEGOTA_DEVNET1_CHAIN_ID.
//
// Variants (each is one frame transaction with the stealth address as sender):
//
//	v1  exact sweep, stealth pays: [proof(stealth), self_verify, SENDER value=B-max_fee to recipient]
//	v2  SENDALL, recipient pays:   [proof(stealth), proof(recipient), only_verify, pay(recipient),
//	                                SENDER set-delegate(sweeper), SENDER sweeper: SELFDESTRUCT(recipient)]
//	v3  control, SENDALL, stealth pays: [proof(stealth), self_verify, set-delegate, SELFDESTRUCT(recipient)]
//	    expected to leave the fee refund on the stealth address.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/holiman/uint256"
)

const seedPrefix = "pq-measure C-126 stealth-sendall-demo "

// sweeperRuntime: if CALLER == ADDRESS, SELFDESTRUCT(calldata[0:32]), else STOP.
// Run as the delegated code of the stealth address in a SENDER frame, CALLER is
// tx.sender, so only the stealth account itself can trigger the sweep.
// ADDRESS CALLER EQ PUSH1 7 JUMPI STOP JUMPDEST PUSH0 CALLDATALOAD SELFDESTRUCT
var sweeperRuntime = []byte{0x30, 0x33, 0x14, 0x60, 0x07, 0x57, 0x00, 0x5b, 0x5f, 0x35, 0xff}

func sweeperInitcode() []byte {
	n := byte(len(sweeperRuntime))
	// PUSH1 n DUP1 PUSH1 9 PUSH0 CODECOPY PUSH0 RETURN
	init := []byte{0x60, n, 0x80, 0x60, 0x09, 0x5f, 0x39, 0x5f, 0xf3}
	return append(init, sweeperRuntime...)
}

var (
	curveN = crypto.S256().Params().N
	logOut *os.File
	label  string
)

func emit(kind string, fields map[string]any) {
	fields["kind"] = kind
	fields["label"] = label
	b, _ := json.Marshal(fields)
	fmt.Println(string(b))
	if logOut != nil {
		logOut.Write(append(b, '\n'))
	}
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "pqmsweep: "+format+"\n", a...)
	os.Exit(1)
}

// seedScalar = sha256(seedPrefix || name) mod n, as a private key.
func seedScalar(name string) *ecdsa.PrivateKey {
	h := sha256.Sum256([]byte(seedPrefix + name))
	k := new(big.Int).Mod(new(big.Int).SetBytes(h[:]), curveN)
	key, err := crypto.ToECDSA(common.LeftPadBytes(k.Bytes(), 32))
	if err != nil {
		die("seed %s: %v", name, err)
	}
	return key
}

type stealth struct {
	Variant      string
	Ephemeral    *ecdsa.PrivateKey
	EphPub       []byte // compressed
	SharedHash   common.Hash
	ViewTag      byte
	Key          *ecdsa.PrivateKey // p_stealth = p_spend + s_h mod n
	Address      common.Address
	RecipientChk bool // recipient side recomputation matches
}

// deriveStealth follows ERC-5564 scheme 1: s = p_eph * P_view,
// s_h = keccak256(compressed(s)), view tag = s_h[0], P_stealth = P_spend + s_h*G.
func deriveStealth(variant string, index int, spend, view *ecdsa.PrivateKey) stealth {
	eph := seedScalar(fmt.Sprintf("ephemeral %s %d", variant, index))
	c := crypto.S256()
	sx, sy := c.ScalarMult(view.PublicKey.X, view.PublicKey.Y, common.LeftPadBytes(eph.D.Bytes(), 32))
	shared := crypto.CompressPubkey(&ecdsa.PublicKey{Curve: c, X: sx, Y: sy})
	sh := crypto.Keccak256Hash(shared)
	// Sender side: P_stealth = P_spend + s_h*G.
	hx, hy := c.ScalarBaseMult(sh[:])
	px, py := c.Add(spend.PublicKey.X, spend.PublicKey.Y, hx, hy)
	addrPub := crypto.PubkeyToAddress(ecdsa.PublicKey{Curve: c, X: px, Y: py})
	// Recipient side: s = p_view * P_eph, then p_stealth = p_spend + s_h.
	rx, ry := c.ScalarMult(eph.PublicKey.X, eph.PublicKey.Y, common.LeftPadBytes(view.D.Bytes(), 32))
	sh2 := crypto.Keccak256Hash(crypto.CompressPubkey(&ecdsa.PublicKey{Curve: c, X: rx, Y: ry}))
	d := new(big.Int).Add(spend.D, new(big.Int).SetBytes(sh2[:]))
	d.Mod(d, curveN)
	key, err := crypto.ToECDSA(common.LeftPadBytes(d.Bytes(), 32))
	if err != nil {
		die("stealth key: %v", err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	return stealth{Variant: variant, Ephemeral: eph, EphPub: crypto.CompressPubkey(&eph.PublicKey), SharedHash: sh,
		ViewTag: sh[0], Key: key, Address: addr, RecipientChk: addr == addrPub && sh == sh2}
}

type keys struct {
	Spend, View, Recipient *ecdsa.PrivateKey
	S                      map[string]stealth
}

func deriveAll(index int) keys {
	k := keys{Spend: seedScalar("spend"), View: seedScalar("view"), Recipient: seedScalar(fmt.Sprintf("recipient %d", index)), S: map[string]stealth{}}
	for _, v := range []string{"v1", "v2", "v3"} {
		k.S[v] = deriveStealth(v, index, k.Spend, k.View)
	}
	return k
}

func emitDerivation(k keys, index int) {
	for _, v := range []string{"v1", "v2", "v3"} {
		s := k.S[v]
		emit("derive", map[string]any{
			"variant": v, "index": index,
			"P_spend":          hexutil.Encode(crypto.CompressPubkey(&k.Spend.PublicKey)),
			"P_view":           hexutil.Encode(crypto.CompressPubkey(&k.View.PublicKey)),
			"meta_address":     "st:eth:" + hexutil.Encode(append(crypto.CompressPubkey(&k.Spend.PublicKey), crypto.CompressPubkey(&k.View.PublicKey)...)),
			"P_ephemeral":      hexutil.Encode(s.EphPub),
			"shared_hash":      s.SharedHash.Hex(),
			"view_tag":         fmt.Sprintf("0x%02x", s.ViewTag),
			"stealth_address":  s.Address.Hex(),
			"recipient_check":  s.RecipientChk,
			"recipient":        crypto.PubkeyToAddress(k.Recipient.PublicKey).Hex(),
			"seed_prefix":      seedPrefix,
			"stealth_key_note": "test key from public seeds, never use with real value",
		})
		if !s.RecipientChk {
			die("derivation mismatch for %s", v)
		}
	}
}

// ---- RPC helpers ----

type node struct {
	c       *rpc.Client
	chainID *big.Int
}

func (n *node) call(res any, method string, args ...any) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n.c.CallContext(ctx, res, method, args...); err != nil {
		die("%s: %v", method, err)
	}
}

func (n *node) balance(a common.Address) *big.Int {
	var b hexutil.Big
	n.call(&b, "eth_getBalance", a, "latest")
	return (*big.Int)(&b)
}

func (n *node) nonce(a common.Address) uint64 {
	var x hexutil.Uint64
	n.call(&x, "eth_getTransactionCount", a, "pending")
	return uint64(x)
}

func (n *node) code(a common.Address) []byte {
	var x hexutil.Bytes
	n.call(&x, "eth_getCode", a, "latest")
	return x
}

func (n *node) baseFee() *big.Int {
	var h struct {
		BaseFee *hexutil.Big `json:"baseFeePerGas"`
	}
	n.call(&h, "eth_getBlockByNumber", "latest", false)
	if h.BaseFee == nil {
		die("no base fee")
	}
	return (*big.Int)(h.BaseFee)
}

func (n *node) sendRaw(tx *types.Transaction) common.Hash {
	b, err := tx.MarshalBinary()
	if err != nil {
		die("encode: %v", err)
	}
	var h common.Hash
	n.call(&h, "eth_sendRawTransaction", hexutil.Encode(b))
	if h != tx.Hash() {
		die("node returned hash %s, local hash %s", h, tx.Hash())
	}
	return h
}

func (n *node) waitReceipt(h common.Hash) map[string]any {
	for i := 0; i < 240; i++ {
		var r map[string]any
		n.call(&r, "eth_getTransactionReceipt", h)
		if r != nil {
			return r
		}
		time.Sleep(time.Second)
	}
	die("no receipt for %s after 240 s", h)
	return nil
}

func hexBig(v any) *big.Int {
	s, _ := v.(string)
	b, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok || !strings.HasPrefix(s, "0x") {
		die("bad hex %v", v)
	}
	return b
}

// ---- chain id guard ----

func guard(n *node, expect uint64) string {
	allowed := map[uint64]string{1337: "local", 705632405: "devnet"}
	if s := os.Getenv("HEGOTA_DEVNET1_CHAIN_ID"); s != "" {
		id, err := strconv.ParseUint(s, 10, 64)
		if err != nil || id == 0 {
			die("bad HEGOTA_DEVNET1_CHAIN_ID")
		}
		allowed[id] = "devnet"
	}
	// Public networks are refused even if someone puts them in the env.
	for _, bad := range []uint64{1, 5, 10, 56, 100, 137, 8453, 17000, 42161, 59144, 534352, 560048, 11155111} {
		delete(allowed, bad)
		if expect == bad {
			die("chain id %d is a public network: refused", bad)
		}
	}
	lab, ok := allowed[expect]
	if !ok {
		die("chain id %d not allowed (1337 local, 705632405 hegota-devnet-0, HEGOTA_DEVNET1_CHAIN_ID)", expect)
	}
	var got hexutil.Big
	n.call(&got, "eth_chainId")
	if (*big.Int)(&got).Uint64() != expect || !(*big.Int)(&got).IsUint64() {
		die("rpc chain id %s != expected %d: refused", (*big.Int)(&got), expect)
	}
	n.chainID = new(big.Int).SetUint64(expect)
	return lab
}

// ---- funding ----

type funder struct {
	dev  common.Address // geth --dev account, signs through eth_sendTransaction
	key  *ecdsa.PrivateKey
	addr common.Address
}

func loadFunder(n *node, mode, keyFile, expectAddr string) funder {
	switch mode {
	case "dev":
		if n.chainID.Uint64() != 1337 {
			die("-fund dev only on the local chain 1337")
		}
		var accs []common.Address
		n.call(&accs, "eth_accounts")
		if len(accs) == 0 {
			die("no dev account")
		}
		return funder{dev: accs[0], addr: accs[0]}
	case "keyfile":
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			die("read key file: %v", err)
		}
		var hexKey string
		for _, l := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(l, "PRIVATE_KEY=") {
				hexKey = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(l, "PRIVATE_KEY=")), "0x")
			}
		}
		key, err := crypto.HexToECDSA(hexKey)
		if err != nil {
			die("bad key in key file (not printed)")
		}
		addr := crypto.PubkeyToAddress(key.PublicKey)
		if !strings.EqualFold(expectAddr, addr.Hex()) {
			die("key file address %s != -expect-funder %s", addr.Hex(), expectAddr)
		}
		return funder{key: key, addr: addr}
	}
	die("-fund must be dev or keyfile")
	return funder{}
}

// send moves value (and optional calldata, to == nil deploys) from the funder.
func (f funder) send(n *node, to *common.Address, value *big.Int, data []byte, gas uint64) common.Hash {
	if f.key == nil {
		args := map[string]any{"from": f.dev, "value": (*hexutil.Big)(value), "gas": hexutil.Uint64(gas)}
		if to != nil {
			args["to"] = *to
		}
		if len(data) > 0 {
			args["input"] = hexutil.Bytes(data)
		}
		var h common.Hash
		n.call(&h, "eth_sendTransaction", args)
		return h
	}
	tip := big.NewInt(params.GWei)
	feeCap := new(big.Int).Add(new(big.Int).Mul(n.baseFee(), big.NewInt(2)), tip)
	tx := types.MustSignNewTx(f.key, types.LatestSignerForChainID(n.chainID), &types.DynamicFeeTx{
		ChainID: n.chainID, Nonce: n.nonce(f.addr), GasTipCap: tip, GasFeeCap: feeCap, Gas: gas, To: to, Value: value, Data: data,
	})
	return n.sendRaw(tx)
}

// ---- frame transaction building ----

const secp256k1ProofGas = params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas

func proofFrame(signer common.Address) types.Frame {
	v := params.Secp256k1VerifierAddress
	data := make([]byte, params.FrameTxClaimLength+65)
	copy(data[common.HashLength-common.AddressLength:], signer[:])
	return types.Frame{Mode: types.ModeProof, Target: &v, GasLimits: types.Limits{Execution: secp256k1ProofGas}, Value: new(uint256.Int), Data: data}
}

func signProof(frame *types.Frame, hash common.Hash, key *ecdsa.PrivateKey) {
	sig, err := crypto.Sign(hash[:], key)
	if err != nil {
		die("sign: %v", err)
	}
	proof := frame.Data[params.FrameTxClaimLength:]
	proof[0] = sig[64]
	copy(proof[1:], sig[:64])
}

// buildTx sets fees and signs every proof frame. proofKeys[i] signs frame i.
// exactFee sets the tip so that the payer pays exactly MaxFee when gas used
// equals max gas.
func buildTx(n *node, sender common.Address, frames []types.Frame, proofKeys []*ecdsa.PrivateKey, feeCapPerGas *big.Int, exactFee bool) (*types.Transaction, uint64) {
	inner := &types.FrameTx{ChainID: uint256.MustFromBig(n.chainID), Sender: sender, Nonce: n.nonce(sender), Frames: frames}
	maxGas, err := types.FrameTxMaxGas(inner.Frames, inner.Sender)
	if err != nil {
		die("max gas: %v", err)
	}
	maxFee := new(uint256.Int).Mul(uint256.MustFromBig(feeCapPerGas), uint256.NewInt(maxGas))
	tip := uint256.NewInt(params.GWei)
	if exactFee {
		// tip * max_gas >= max_fee, so max_cost = max_fee at any base fee
		// below feeCapPerGas, and the payer refund is zero when gas_used = max_gas.
		tip = uint256.MustFromBig(feeCapPerGas)
	}
	inner.Fees = types.Fees{MaxFee: maxFee, MaxPriorityFeePerGas: tip}
	signer := types.NewBogotaSigner(n.chainID)
	h := signer.Hash(types.NewTx(inner))
	for i, k := range proofKeys {
		signProof(&inner.Frames[i], h, k)
	}
	return types.NewTx(inner), maxGas
}

func minBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) < 0 {
		return a
	}
	return b
}

// sweepLogValue returns the amount of the EIP-7708 transfer log in the last frame.
func sweepLogValue(r map[string]any) *big.Int {
	frs, _ := r["frameReceipts"].([]any)
	if len(frs) == 0 {
		return new(big.Int)
	}
	last, _ := frs[len(frs)-1].(map[string]any)
	logs, _ := last["logs"].([]any)
	if len(logs) != 1 {
		return new(big.Int)
	}
	l, _ := logs[0].(map[string]any)
	return hexBig(l["data"])
}

func accountExists(n *node, a common.Address) bool {
	return n.balance(a).Sign() > 0 || n.nonce(a) > 0 || len(n.code(a)) > 0
}

type snap struct{ Stealth, Recipient *big.Int }

func balances(n *node, s, r common.Address) snap {
	return snap{n.balance(s), n.balance(r)}
}

func frameSummary(tx *types.Transaction) []map[string]any {
	var out []map[string]any
	sender := *tx.FrameSender()
	for i, f := range tx.Frames() {
		mode := map[uint64]string{0: "DEFAULT", 1: "VERIFY", 2: "SENDER", 3: "PROOF"}[f.Mode]
		m := map[string]any{"i": i, "mode": mode, "flags": f.Flags, "target": f.ResolvedTarget(sender).Hex(),
			"exec_limit": f.GasLimits.Execution, "state_limit": f.GasLimits.State, "value": f.Value.Dec(), "data_len": len(f.Data)}
		if f.Mode == types.ModeSender && len(f.Data) == types.FrameTxSetDelegateDataLength {
			m["note"] = "set-delegate " + common.BytesToAddress(f.Data[4:]).Hex()
		}
		out = append(out, m)
	}
	return out
}

func check(name string, ok bool, detail string) bool {
	emit("check", map[string]any{"check": name, "pass": ok, "detail": detail})
	return ok
}

func runVariant(n *node, k keys, variant string, f funder, amount, recipientFund *big.Int, sweeper common.Address, feeCapPerGas *big.Int) bool {
	s := k.S[variant]
	recipient := crypto.PubkeyToAddress(k.Recipient.PublicKey)
	if n.nonce(s.Address) != 0 || len(n.code(s.Address)) != 0 {
		die("%s stealth %s already used on this chain: pick another -index", variant, s.Address)
	}
	// Fund the stealth address (the "payment") and make sure the recipient exists
	// and, for v2, can pay the fee.
	var hs []common.Hash
	if have := n.balance(s.Address); have.Cmp(amount) < 0 {
		hs = append(hs, f.send(n, &s.Address, new(big.Int).Sub(amount, have), nil, 300_000)) // a new account costs state gas under EIP-8037
	}
	if n.balance(recipient).Cmp(recipientFund) < 0 {
		hs = append(hs, f.send(n, &recipient, new(big.Int).Sub(recipientFund, n.balance(recipient)), nil, 300_000)) // a new account costs state gas under EIP-8037
	}
	for _, h := range hs {
		r := n.waitReceipt(h)
		emit("fund", map[string]any{"variant": variant, "tx": h.Hex(), "status": r["status"], "block": r["blockNumber"]})
		if r["status"] != "0x1" {
			die("funding failed")
		}
	}
	if !accountExists(n, recipient) {
		die("recipient does not exist")
	}
	before := balances(n, s.Address, recipient)
	B := before.Stealth
	var (
		frames  []types.Frame
		keysFor []*ecdsa.PrivateKey
		exact   bool
		value   *big.Int
	)
	sweepData := common.LeftPadBytes(recipient[:], 32)
	setDelegate := append(append([]byte{}, types.FrameTxSetDelegateSelector...), sweeper[:]...)
	authState := uint64(params.AuthorizationCreationSize) * 1530 * 2 // headroom over CPSB 1,530; unused state gas is refunded
	switch variant {
	case "v1":
		// Exact limits so gas_used == max_gas: proof is charged its full limit,
		// self_verify pays the warm access of tx.sender (100), the SENDER frame the
		// cold access of the (existing) recipient (3,000).
		frames = []types.Frame{
			proofFrame(s.Address),
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, Target: &recipient, GasLimits: types.Limits{Execution: params.ColdAccountAccessAmsterdam}, Value: new(uint256.Int)},
		}
		keysFor = []*ecdsa.PrivateKey{s.Key}
		exact = true
	case "v2":
		frames = []types.Frame{
			proofFrame(s.Address),
			proofFrame(recipient),
			{Mode: types.ModeVerify, Flags: types.ApproveExecution, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
			{Mode: types.ModeVerify, Flags: types.ApprovePayment, Target: &recipient, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 10_000, State: authState}, Value: new(uint256.Int), Data: setDelegate},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 20_000}, Value: new(uint256.Int), Data: sweepData},
		}
		keysFor = []*ecdsa.PrivateKey{s.Key, k.Recipient}
	case "v3":
		frames = []types.Frame{
			proofFrame(s.Address),
			{Mode: types.ModeVerify, Flags: types.ApproveExecutionAndPayment, GasLimits: types.Limits{Execution: 5_000}, Value: new(uint256.Int)},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 10_000, State: authState}, Value: new(uint256.Int), Data: setDelegate},
			{Mode: types.ModeSender, GasLimits: types.Limits{Execution: 20_000}, Value: new(uint256.Int), Data: sweepData},
		}
		keysFor = []*ecdsa.PrivateKey{s.Key}
	}
	if variant == "v1" {
		// value = B - max_fee, known before signing because max_fee is. max_gas
		// depends on whether the frame carries value (TX_VALUE_COST in the
		// intrinsic gas), so size it with a non-zero placeholder.
		frames[2].Value = uint256.NewInt(1)
		_, maxGas := buildTx(n, s.Address, frames, keysFor, feeCapPerGas, true)
		maxFee := new(big.Int).Mul(feeCapPerGas, new(big.Int).SetUint64(maxGas))
		value = new(big.Int).Sub(B, maxFee)
		if value.Sign() <= 0 {
			die("v1: balance %s does not cover max fee %s", B, maxFee)
		}
		frames[2].Value = uint256.MustFromBig(value)
	}
	tx, maxGas := buildTx(n, s.Address, frames, keysFor, feeCapPerGas, exact)
	maxFee := tx.FrameMaxFee().ToBig()
	emit("tx", map[string]any{"variant": variant, "hash": tx.Hash().Hex(), "sender": s.Address.Hex(), "recipient": recipient.Hex(),
		"max_gas": maxGas, "max_fee": maxFee.String(), "tip_per_gas": tx.GasTipCap().String(),
		"base_fee_at_build": n.baseFee().String(), "frames": frameSummary(tx), "sweeper": sweeper.Hex(),
		"stealth_before": before.Stealth.String(), "recipient_before": before.Recipient.String()})
	h := n.sendRaw(tx)
	r := n.waitReceipt(h)
	after := balances(n, s.Address, recipient)
	gasUsed := hexBig(r["gasUsed"])
	price := hexBig(r["effectiveGasPrice"])
	emit("receipt", map[string]any{"variant": variant, "receipt": r})
	emit("balances", map[string]any{"variant": variant, "stealth_before": before.Stealth.String(), "stealth_after": after.Stealth.String(),
		"recipient_before": before.Recipient.String(), "recipient_after": after.Recipient.String(),
		"gas_used": gasUsed.String(), "effective_gas_price": price.String(), "payer": r["payer"],
		"stealth_code_after": hexutil.Encode(n.code(s.Address)), "stealth_nonce_after": n.nonce(s.Address)})
	ok := check(variant+" status 1", r["status"] == "0x1", fmt.Sprint(r["status"]))
	moved := new(big.Int).Sub(after.Recipient, before.Recipient)
	switch variant {
	case "v1":
		paid := new(big.Int).Sub(new(big.Int).Sub(B, after.Stealth), moved)
		ok = check("v1 stealth balance after == 0", after.Stealth.Sign() == 0, after.Stealth.String()) && ok
		ok = check("v1 recipient gained B - max_fee", moved.Cmp(value) == 0, moved.String()+" vs "+value.String()) && ok
		ok = check("v1 fee paid by stealth == max_fee", paid.Cmp(maxFee) == 0, paid.String()+" vs "+maxFee.String()) && ok
		ok = check("v1 gas_used == max_gas", gasUsed.Uint64() == maxGas, fmt.Sprintf("%d vs %d", gasUsed.Uint64(), maxGas)) && ok
		ok = check("v1 payer is stealth", strings.EqualFold(fmt.Sprint(r["payer"]), s.Address.Hex()), fmt.Sprint(r["payer"])) && ok
	case "v2":
		fee := new(big.Int).Mul(gasUsed, price)
		ok = check("v2 stealth balance after == 0", after.Stealth.Sign() == 0, after.Stealth.String()) && ok
		ok = check("v2 recipient gained B - fee (fee = gas_used * effective price)", moved.Cmp(new(big.Int).Sub(B, fee)) == 0,
			fmt.Sprintf("moved %s, B %s, fee %s", moved, B, fee)) && ok
		ok = check("v2 SELFDESTRUCT transfer log in the sweep frame carries the full balance B", sweepLogValue(r).Cmp(B) == 0, sweepLogValue(r).String()) && ok
		ok = check("v2 payer is recipient", strings.EqualFold(fmt.Sprint(r["payer"]), recipient.Hex()), fmt.Sprint(r["payer"])) && ok
		ok = check("v2 stealth code is a delegation to the sweeper", hexutil.Encode(n.code(s.Address)) == hexutil.Encode(append([]byte{0xef, 0x01, 0x01}, sweeper[:]...)), hexutil.Encode(n.code(s.Address))) && ok
	case "v3":
		// Spec fee arithmetic with the including block's base fee:
		// max_cost = base*max_gas + min(tip*max_gas, max_fee - base*max_gas),
		// paid = base*gas_used + min(tip*gas_used, max_cost - base*gas_used), refund = max_cost - paid.
		var blk struct {
			BaseFee *hexutil.Big `json:"baseFeePerGas"`
		}
		n.call(&blk, "eth_getBlockByNumber", r["blockNumber"], false)
		base := (*big.Int)(blk.BaseFee)
		tip := tx.GasTipCap()
		mg := new(big.Int).SetUint64(maxGas)
		required := new(big.Int).Mul(base, mg)
		maxCost := new(big.Int).Add(required, minBig(new(big.Int).Mul(tip, mg), new(big.Int).Sub(maxFee, required)))
		baseFeePaid := new(big.Int).Mul(base, gasUsed)
		paid := new(big.Int).Add(baseFeePaid, minBig(new(big.Int).Mul(tip, gasUsed), new(big.Int).Sub(maxCost, baseFeePaid)))
		refund := new(big.Int).Sub(maxCost, paid)
		ok = check("v3 (control) SELFDESTRUCT moved B - max_cost", moved.Cmp(new(big.Int).Sub(B, maxCost)) == 0 && sweepLogValue(r).Cmp(moved) == 0,
			fmt.Sprintf("moved %s, max_cost %s", moved, maxCost)) && ok
		ok = check("v3 (control) stealth keeps the nonzero payer refund max_cost - paid", after.Stealth.Cmp(refund) == 0 && refund.Sign() > 0,
			fmt.Sprintf("after %s, refund %s, paid %s", after.Stealth, refund, paid)) && ok
	}
	return ok
}

func main() {
	var (
		mode       = flag.String("mode", "derive", "derive | run")
		rpcURL     = flag.String("rpc", "http://127.0.0.1:8545", "RPC endpoint")
		expectID   = flag.Uint64("expect-chain-id", 0, "required for run: the chain id the RPC must report")
		index      = flag.Int("index", 0, "run index, picks fresh ephemeral keys and a fresh recipient")
		variants   = flag.String("variants", "v1,v2,v3", "comma separated")
		fundMode   = flag.String("fund", "dev", "dev (geth --dev account) | keyfile")
		keyFile    = flag.String("keyfile", "", "funder key file with PRIVATE_KEY=0x..., never printed")
		expectFund = flag.String("expect-funder", "", "address the key file must hold")
		amountWei  = flag.String("amount", "10000000000000000", "wei sent to each stealth address")
		recipWei   = flag.String("recipient-fund", "1000000000000000", "minimum recipient balance in wei (pays the v2 fee)")
		feeMult    = flag.Int64("fee-mult", 3, "fee cap per gas = fee-mult * base fee + 1 gwei")
		out        = flag.String("out", "", "append JSON lines here")
	)
	flag.Parse()
	label = "local"
	if *out != "" {
		var err error
		logOut, err = os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			die("%v", err)
		}
		defer logOut.Close()
	}
	k := deriveAll(*index)
	if *mode == "derive" {
		label = "offline"
		emitDerivation(k, *index)
		return
	}
	if *mode != "run" {
		die("unknown -mode")
	}
	if *expectID == 0 {
		die("-expect-chain-id is required")
	}
	c, err := rpc.Dial(*rpcURL)
	if err != nil {
		die("dial: %v", err)
	}
	n := &node{c: c}
	label = guard(n, *expectID)
	emitDerivation(k, *index)
	f := loadFunder(n, *fundMode, *keyFile, *expectFund)
	emit("setup", map[string]any{"chain_id": n.chainID.String(), "funder": f.addr.Hex(), "index": *index})
	amount, ok1 := new(big.Int).SetString(*amountWei, 10)
	recipFund, ok2 := new(big.Int).SetString(*recipWei, 10)
	if !ok1 || !ok2 {
		die("bad amount")
	}
	// Deploy the sweeper once (needed by v2 and v3).
	var sweeper common.Address
	if strings.Contains(*variants, "v2") || strings.Contains(*variants, "v3") {
		h := f.send(n, nil, new(big.Int), sweeperInitcode(), 1_000_000) // EIP-8037: account creation and code deposit are state gas
		r := n.waitReceipt(h)
		sweeper = common.HexToAddress(fmt.Sprint(r["contractAddress"]))
		got := n.code(sweeper)
		emit("deploy", map[string]any{"tx": h.Hex(), "status": r["status"], "sweeper": sweeper.Hex(), "runtime": hexutil.Encode(got)})
		if hexutil.Encode(got) != hexutil.Encode(sweeperRuntime) {
			die("sweeper runtime mismatch")
		}
	}
	all := true
	for _, v := range strings.Split(*variants, ",") {
		if _, ok := k.S[v]; !ok {
			die("unknown variant %s", v)
		}
		feeCap := new(big.Int).Add(new(big.Int).Mul(n.baseFee(), big.NewInt(*feeMult)), big.NewInt(params.GWei))
		all = runVariant(n, k, v, f, amount, recipFund, sweeper, feeCap) && all
	}
	emit("result", map[string]any{"all_checks_pass": all})
	if !all {
		os.Exit(2)
	}
}
