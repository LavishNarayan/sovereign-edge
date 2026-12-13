package main

import (
	"encoding/hex"
	"fmt"

	"github.com/sovereign-edge/sovereign-edge/audit-ledger/pkg/merkle"
)

func main() {
	emptyRoot := merkle.EmptyRootHash()
	fmt.Printf("sovereign-audit rfc6962 empty_root=%s\n", hex.EncodeToString(emptyRoot[:]))
}
