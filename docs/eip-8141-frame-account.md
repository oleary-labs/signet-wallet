# SignetFrameAccount — EIP-8141 Frame Transaction Support

## Summary

SignetFrameAccount is a smart account that validates FROST threshold Schnorr signatures natively in an EIP-8141 VERIFY frame. It eliminates the entire ERC-4337 stack — no bundler, no EntryPoint, no paymaster contracts required.

First confirmed transaction: [`0xf7a6e32...`](https://demo.eip-8141.ethrex.xyz:8082/tx/0xf7a6e32867c09525f741109ec242db4953ac340abec43b86fdbc09553602dd78) on ethrex testnet (chain 1729).

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Frame Transaction (type 0x06)                              │
│                                                             │
│  frame[0]: VERIFY (mode=0x0301)                             │
│    → calls SignetFrameAccount.verifyAndApprove(frostSig)    │
│    → reads sigHash via TXPARAM(0x08, 0)                     │
│    → STATICCALLs FROSTVerifierSimple.verify(...)            │
│    → calls APPROVE(0, 0, 3) on success                     │
│                                                             │
│  frame[1]: SENDER (mode=0x0002)                             │
│    → calls SignetFrameAccount.execute(dest, value, data)    │
│    → forwards call to destination                           │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

Compared to the ERC-4337 flow:

| | ERC-4337 (SignetAccount) | EIP-8141 (SignetFrameAccount) |
|---|---|---|
| Submission | UserOp → bundler → EntryPoint.handleOps() | eth_sendRawTransaction (type 0x06) |
| Verification | EntryPoint calls validateUserOp() | VERIFY frame calls verifyAndApprove() |
| Message hash | EntryPoint computes userOpHash | TXPARAM(0x08) returns sigHash |
| Gas payment | Paymaster deposit in EntryPoint | APPROVE(scope=3) deducts from account |
| Execution | EntryPoint calls execute() | SENDER frame calls execute() |
| Gas cost | ~200k+ (EntryPoint overhead) | ~50k total |

## Deployed Contracts (ethrex testnet, chain 1729)

| Contract | Address |
|---|---|
| FROSTVerifierSimple | `0x9caA517aD8fE2d1bF48Aa90a43922A585f8a5a39` |
| SignetFrameAccount | `0x0C08c0d1bc9B1f7F29d45b2741C0c371c6536AA6` |

RPC: `https://demo.eip-8141.ethrex.xyz/rpc`

Group public key: `0x03d767f7b8ea5428dd5e433645548bc97a566c0f5b4d7dfa1d31a7486f0931737b`
Signer: `0xac33da48f67eea3fd32ad9db51e8ca1adc0f8439`

## Contract Sources

### SignetFrameAccount (`src/SignetFrameAccount.yul`)

Pure Yul contract compiled with `solc --strict-assembly`. Uses `verbatim` for EIP-8141 opcodes since standard Solidity doesn't support them.

**Storage layout:**
- Slot 0: signer address
- Slot 1: groupPublicKey length (always 33)
- Slot 2: groupPublicKey first 32 bytes
- Slot 3: groupPublicKey 33rd byte
- Slot 4: initialized flag

**Functions:**
- `initialize(bytes,address)` — one-time setup (no constructor in Yul deploy)
- `verifyAndApprove(bytes)` — VERIFY handler: TXPARAM → FROST verify → APPROVE
- `execute(address,uint256,bytes)` — SENDER handler: forward call (onlySelf)
- `signer()`, `groupPublicKey()`, `initialized()` — view functions
- `receive()` — accept ETH

### FROSTVerifierSimple (`src/FROSTVerifierSimple.sol`)

Wrapper around FROSTVerifier with all fixed-size arguments for easy Yul interop:

```solidity
function verify(
    bytes32 sigHash,
    bytes32 sigR,
    bytes32 sigZ,
    uint8 sigV,
    bytes32 pubkeyWord1,  // first 32 bytes of compressed key
    uint8 pubkeyLastByte, // 33rd byte
    address signer
) external view returns (bool)
```

Gas cost: ~37k for FROST verification.

## Compilation & Deployment

```bash
# Compile (requires solc 0.8.28+)
SOLC="$HOME/Library/Application Support/svm/0.8.28/solc-0.8.28"
"$SOLC" --strict-assembly src/SignetFrameAccount.yul --bin

# Deploy
cast send --rpc-url https://demo.eip-8141.ethrex.xyz/rpc \
  --private-key $KEY --create "0x<bytecode>"

# Initialize
cast send <ADDR> "initialize(bytes,address)" \
  <compressed-group-pubkey> <signer-address> \
  --rpc-url https://demo.eip-8141.ethrex.xyz/rpc --private-key $KEY

# Fund
cast send <ADDR> --value 1ether \
  --rpc-url https://demo.eip-8141.ethrex.xyz/rpc --private-key $KEY
```

## Testnet Binary Specifics

The ethrex demo testnet runs commit `7dc6a36fb` on branch `eip-8141-1-demo`. Several aspects differ from the current EIP-8141 spec:

### Frame format (4 fields, not 6)

```
rlp([mode, target, gas_limit, data])
```

No separate `flags` or `value` fields — the mode packs the scope bits.

### Mode field (packed u32)

```
bits  0..7   execution mode (0=DEFAULT, 1=VERIFY, 2=SENDER)
bits  8..9   allowed APPROVE scope (must match exactly)
bit   10     atomic batch flag
```

Common values:
- `0x0301` — VERIFY, allowed_scope=3 (combined sender+payer)
- `0x0002` — SENDER

### APPROVE scope values

| scope | meaning |
|---|---|
| 1 | sender approval |
| 2 | payer approval |
| 3 | combined (sender + payer) |

### TXPARAM (0xB0) — takes 2 inputs

```yul
let sigHash := verbatim_2i_1o(hex"B0", 0x08, 0)
```

Raw bytecode: `PUSH1 0x00, PUSH1 0x08, TXPARAM`

### APPROVE (0xAA) — takes 3 inputs

```yul
verbatim_3i_0o(hex"AA", 0, 0, 3)
```

Raw bytecode: `PUSH1 0x03, PUSH1 0x00, PUSH1 0x00, APPROVE`

Stack order: scope (bottom), length, offset (top).

## Cross-Chain Signing Model

The Signet protocol (factory, groups, bootstrap nodes) stays on Sepolia. FROST signing is chain-agnostic — nodes sign whatever 32-byte message hash is presented.

```
┌──────────────┐     sigHash      ┌──────────────────┐
│  signet-ui   │ ──────────────── │  Bootstrap Nodes  │
│  (browser)   │                  │  (Sepolia group)  │
│              │ ◄── FROST sig ── │                    │
└──────────────┘                  └──────────────────┘
       │
       │ eth_sendRawTransaction (type 0x06)
       ▼
┌──────────────────────────────┐
│  ethrex (chain 1729)         │
│  SignetFrameAccount verifies │
│  FROST sig on-chain          │
└──────────────────────────────┘
```

## Key Learnings

1. **Solidity can't emit custom opcodes** — `verbatim` only works in Yul compiled with `--strict-assembly`. Bytecode patching of Solidity output corrupts the jump table.

2. **External verifier pattern** — deploy FROST verification as a separate Solidity contract, call it via STATICCALL from the Yul account. Keeps complex crypto in Solidity while the account logic lives in Yul.

3. **Fixed-size args for Yul interop** — ABI-encoding dynamic `bytes` in Yul is error-prone. The `FROSTVerifierSimple` wrapper takes all fixed-size args (`bytes32`, `uint8`, `address`).

4. **Mode bits matter** — the VERIFY frame's allowed_scope (bits 8-9) must exactly match the APPROVE scope value. Mismatch = silent rejection.

5. **Gas efficiency** — entire frame tx (FROST verify + execute) costs ~50k gas, compared to 200k+ for the equivalent ERC-4337 UserOp flow.
