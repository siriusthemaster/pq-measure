// signtx: builds and signs one EIP-1559 transaction for hegota-devnet-0 (chain id 705632405 only).
// The key is read from -keyfile (one 0x-prefixed hex key, or PRIVATE_KEY=0x...) and never printed.
// Value is always 0, gas limit at most 30,000,000 (Amsterdam allows tx.gas above the EIP-7825 cap;
// the extra is an EIP-8037 state gas reservoir), max fee at most 2 gwei. Output: "<tx hash> <raw tx hex>" on stdout. -addr-only prints the key's address.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const chainID = 705632405

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

func main() {
	keyfile := flag.String("keyfile", "", "devnet key file")
	expect := flag.String("expect-addr", "", "address the key must have")
	addrOnly := flag.Bool("addr-only", false, "print the key's address and exit")
	nonce := flag.Uint64("nonce", 0, "")
	to := flag.String("to", "", "recipient; empty means contract creation")
	dataFile := flag.String("datafile", "", "file with 0x hex calldata or initcode")
	gas := flag.Uint64("gas", 0, "gas limit")
	maxFee := flag.Int64("maxfee", 0, "max fee per gas (wei)")
	tip := flag.Int64("tip", 0, "max priority fee per gas (wei)")
	flag.Parse()
	raw, err := os.ReadFile(*keyfile)
	if err != nil {
		die("cannot read key file")
	}
	s := strings.TrimSpace(string(raw))
	s = strings.TrimPrefix(s, "PRIVATE_KEY=")
	s = strings.TrimPrefix(strings.TrimSpace(s), "0x")
	key, err := crypto.HexToECDSA(s)
	if err != nil {
		die("bad key")
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	if *addrOnly {
		fmt.Println(addr.Hex())
		return
	}
	if *expect == "" || !strings.EqualFold(addr.Hex(), *expect) {
		die("key address does not match -expect-addr")
	}
	if *gas == 0 || *gas > 30_000_000 || *maxFee <= 0 || *tip < 0 || *tip > *maxFee {
		die("bad gas or fee")
	}
	if *maxFee > 2_000_000_000 {
		die("max fee above 2 gwei refused")
	}
	d, err := os.ReadFile(*dataFile)
	if err != nil {
		die("cannot read data file")
	}
	data, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(d)), "0x"))
	if err != nil {
		die("bad data hex")
	}
	var toAddr *common.Address
	if *to != "" {
		a := common.HexToAddress(*to)
		toAddr = &a
	}
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(chainID), Nonce: *nonce, GasTipCap: big.NewInt(*tip),
		GasFeeCap: big.NewInt(*maxFee), Gas: *gas, To: toAddr, Value: big.NewInt(0), Data: data})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(big.NewInt(chainID)), key)
	if err != nil {
		die("sign failed")
	}
	b, _ := signed.MarshalBinary()
	fmt.Printf("%s 0x%s\n", signed.Hash().Hex(), hex.EncodeToString(b))
}
