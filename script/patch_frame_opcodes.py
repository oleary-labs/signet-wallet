#!/usr/bin/env python3
"""
Patch SignetFrameAccount bytecode to replace placeholder opcodes with
EIP-8141 custom opcodes (TXPARAM=0xb0, APPROVE=0xaa).

Reads the forge compilation output, patches the deployed bytecode,
adjusts all JUMP/JUMPI targets and PUSH-encoded jump destinations,
and writes the patched bytecode to stdout (hex-encoded).

Usage:
    python3 script/patch_frame_opcodes.py > patched_bytecode.hex

The patched bytecode can be deployed via cast:
    cast send --create $(cat patched_bytecode.hex) --rpc-url <ethrex_rpc> --private-key <key>

Or with constructor args appended (ABI-encoded groupPublicKey + signer).
"""

import json
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

ARTIFACT = Path("out/SignetFrameAccount.sol/SignetFrameAccount.json")

# Opcodes
SELFBALANCE = 0x47
SELFDESTRUCT = 0xFF
TXPARAM = 0xB0
APPROVE = 0xAA
PUSH0 = 0x5F
PUSH1 = 0x60
JUMPDEST = 0x5B
JUMP = 0x56
JUMPI = 0x57


def find_all_jumpdests(code: bytes) -> set[int]:
    """Find all JUMPDEST offsets, skipping over PUSH data."""
    dests = set()
    i = 0
    while i < len(code):
        op = code[i]
        if op == JUMPDEST:
            dests.add(i)
        if 0x60 <= op <= 0x7F:
            i += (op - 0x5F)  # skip PUSH data
        i += 1
    return dests


def find_push_references(code: bytes) -> list[tuple[int, int, int]]:
    """Find all PUSH1/PUSH2 that reference jump destinations.
    Returns [(push_offset, push_size, target_value), ...]"""
    refs = []
    i = 0
    while i < len(code):
        op = code[i]
        if op == PUSH1 and i + 2 < len(code):
            target = code[i + 1]
            refs.append((i, 1, target))
        elif op == 0x61 and i + 3 < len(code):  # PUSH2
            target = (code[i + 1] << 8) | code[i + 2]
            refs.append((i, 2, target))
        if 0x60 <= op <= 0x7F:
            i += (op - 0x5F)
        i += 1
    return refs


def patch_bytecode(code: bytearray) -> bytearray:
    """Apply all patches and fix up jump targets."""
    hex_code = code.hex()

    # Find patch locations
    # 1. APPROVE patches: PUSH1 <scope> SELFDESTRUCT → PUSH1 <scope> PUSH0 PUSH0 APPROVE
    approve_patches = []
    for scope in [0x02, 0x03]:
        pattern = f"60{scope:02x}ff"
        idx = hex_code.index(pattern) // 2
        approve_patches.append((idx, scope))
        print(f"  APPROVE(scope={scope}) at 0x{idx:04x}", file=sys.stderr)

    # 2. TXPARAM patch: SELFBALANCE → PUSH1 0x08 TXPARAM
    # Find the SELFBALANCE that's our placeholder (should be in _verifyFrost)
    # It's the one NOT in the metadata section (metadata starts near the end)
    txparam_offset = None
    i = 0
    while i < len(code) - 200:  # skip last 200 bytes (metadata)
        if code[i] == SELFBALANCE:
            # Verify it's not inside PUSH data
            txparam_offset = i
            break
        if 0x60 <= code[i] <= 0x7F:
            i += (code[i] - 0x5F)
        i += 1

    if txparam_offset is None:
        print("ERROR: Could not find SELFBALANCE placeholder", file=sys.stderr)
        sys.exit(1)
    print(f"  TXPARAM at 0x{txparam_offset:04x}", file=sys.stderr)

    # Collect all patches as (offset, old_len, new_bytes)
    patches = []

    # TXPARAM: replace 1 byte with 4 bytes (PUSH1 0x08, PUSH0, TXPARAM)
    # TXPARAM takes 2 inputs: (paramId, index) — index=0 for frame txs
    patches.append((txparam_offset, 1, bytes([PUSH1, 0x08, PUSH0, TXPARAM])))

    # APPROVE: replace 3 bytes with 5 bytes (PUSH1 scope, PUSH0, PUSH0, APPROVE)
    # verbatim_3i_0o(0xAA, offset, length, scope) — stack: [scope, length=0, offset=0(top)]
    # APPROVE pops offset(top), length, scope(bottom) → approve(0, 0, scope)
    for offset, scope in sorted(approve_patches):
        patches.append((offset, 3, bytes([PUSH1, scope, PUSH0, PUSH0, APPROVE])))

    # Sort patches by offset (ascending)
    patches.sort(key=lambda p: p[0])

    # Compute the offset shift map: for any original offset, how much it shifts
    # after all patches before it are applied.
    # Each patch at original offset O replaces old_len bytes with new_len bytes,
    # shifting everything after O by (new_len - old_len).
    shifts = []  # (original_offset, delta)
    cumulative = 0
    for offset, old_len, new_bytes in patches:
        shifts.append((offset + old_len, cumulative + len(new_bytes) - old_len))
        cumulative += len(new_bytes) - old_len

    def new_offset(orig: int) -> int:
        """Map an original offset to its post-patch offset."""
        shift = 0
        for boundary, delta in shifts:
            if orig >= boundary:
                shift = delta
        return orig + shift

    # Find all JUMPDESTs in original code
    jumpdests = find_all_jumpdests(code)

    # Apply patches to produce new code
    result = bytearray()
    prev = 0
    for offset, old_len, new_bytes in patches:
        result.extend(code[prev:offset])
        result.extend(new_bytes)
        prev = offset + old_len
    result.extend(code[prev:])

    # Now fix all PUSH1/PUSH2 values that reference JUMPDESTs
    # We need to find them in the NEW code, but their targets refer to OLD offsets
    # Strategy: scan the new code for PUSH1/PUSH2 followed by JUMP/JUMPI,
    # and adjust any that pointed to a JUMPDEST in the original code.
    i = 0
    fixed = 0
    while i < len(result):
        op = result[i]
        if op == PUSH1 and i + 2 < len(result):
            target = result[i + 1]
            if target in jumpdests:
                new_target = new_offset(target)
                if new_target != target and new_target < 256:
                    result[i + 1] = new_target
                    fixed += 1
        elif op == 0x61 and i + 3 < len(result):  # PUSH2
            target = (result[i + 1] << 8) | result[i + 2]
            if target in jumpdests:
                new_target = new_offset(target)
                if new_target != target:
                    result[i + 1] = (new_target >> 8) & 0xFF
                    result[i + 2] = new_target & 0xFF
                    fixed += 1
        if 0x60 <= op <= 0x7F:
            i += (op - 0x5F)
        i += 1

    print(f"  Fixed {fixed} jump references", file=sys.stderr)
    print(f"  Original size: {len(code)}, patched size: {len(result)}", file=sys.stderr)

    # Verify all JUMPDESTs are still valid
    new_dests = find_all_jumpdests(result)
    for orig_dest in jumpdests:
        expected = new_offset(orig_dest)
        if expected not in new_dests:
            print(f"  WARNING: JUMPDEST at original 0x{orig_dest:04x} "
                  f"(new 0x{expected:04x}) not found in patched code",
                  file=sys.stderr)

    return result


def main():
    if not ARTIFACT.exists():
        print(f"ERROR: {ARTIFACT} not found. Run 'forge build' first.", file=sys.stderr)
        sys.exit(1)

    data = json.loads(ARTIFACT.read_text())

    # Patch deployed bytecode (runtime code)
    deployed = bytearray.fromhex(data["deployedBytecode"]["object"][2:])
    print("Patching deployed bytecode...", file=sys.stderr)
    patched = patch_bytecode(deployed)

    # Build a minimal init code wrapper that just returns the patched runtime.
    # The original init code has constructor logic with its own jump tables that
    # break when the embedded deployed code changes size. Instead, we deploy the
    # patched runtime directly and initialize storage via a separate call.
    #
    # Init code: CODECOPY(0, prefix_len, runtime_len) then RETURN(0, runtime_len)
    #
    #   PUSH2 <len>     61 XX XX     ;; runtime length
    #   PUSH1 <off>     60 0e        ;; offset = 14 (prefix length)
    #   PUSH1 0x00      60 00        ;; destOffset = 0
    #   CODECOPY         39
    #   PUSH2 <len>     61 XX XX     ;; runtime length (for RETURN)
    #   PUSH1 0x00      60 00        ;; offset = 0
    #   RETURN           f3
    #   Total: 14 bytes

    size = len(patched)
    prefix_len = 14
    init_code = bytearray([
        0x61, (size >> 8) & 0xFF, size & 0xFF,   # PUSH2 runtime_len
        0x60, prefix_len,                          # PUSH1 offset
        0x60, 0x00,                                # PUSH1 0 (destOffset)
        0x39,                                      # CODECOPY
        0x61, (size >> 8) & 0xFF, size & 0xFF,    # PUSH2 runtime_len
        0x60, 0x00,                                # PUSH1 0
        0xF3,                                      # RETURN
    ])
    assert len(init_code) == prefix_len

    init_code.extend(patched)

    print(f"\nMinimal init code: {prefix_len} prefix + {size} runtime = {len(init_code)} bytes",
          file=sys.stderr)
    print(f"\nNOTE: This init code does NOT run the constructor. After deployment,", file=sys.stderr)
    print(f"call initialize(groupPublicKey, signer) to set up the account.", file=sys.stderr)
    sys.stdout.write("0x" + init_code.hex())


if __name__ == "__main__":
    main()
