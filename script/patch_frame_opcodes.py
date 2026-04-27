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

    # TXPARAM: replace 1 byte with 3 bytes (PUSH1 0x08, TXPARAM)
    patches.append((txparam_offset, 1, bytes([PUSH1, 0x08, TXPARAM])))

    # APPROVE: replace 3 bytes with 5 bytes (PUSH1 scope, PUSH0, PUSH0, APPROVE)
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
    patched_deployed = patch_bytecode(deployed)

    # Patch init bytecode (creation code) — it contains the deployed code as a suffix
    init = bytearray.fromhex(data["bytecode"]["object"][2:])
    # The init code copies the deployed code. Find where deployed code starts in init.
    deployed_hex = deployed.hex()
    init_hex = init.hex()
    deploy_start = init_hex.index(deployed_hex) // 2
    print(f"\nDeployed code starts at offset 0x{deploy_start:04x} in init code", file=sys.stderr)

    # Replace the deployed portion within init code
    patched_init = bytearray(init[:deploy_start])
    patched_init.extend(patched_deployed)
    # The init code has a CODECOPY length that may need updating
    size_delta = len(patched_deployed) - len(deployed)
    if size_delta != 0:
        print(f"Size changed by {size_delta} bytes — init code CODECOPY size needs fixing",
              file=sys.stderr)
        # Find CODECOPY size in init code (typically a PUSH2 near the start)
        # Look for the deployed code length as a PUSH2 value
        orig_len = len(deployed)
        for i in range(len(init[:deploy_start]) - 2):
            if init[i] == 0x61:  # PUSH2
                val = (init[i+1] << 8) | init[i+2]
                if val == orig_len:
                    new_len = len(patched_deployed)
                    patched_init[i+1] = (new_len >> 8) & 0xFF
                    patched_init[i+2] = new_len & 0xFF
                    print(f"  Fixed CODECOPY size at init offset 0x{i:04x}: {orig_len} → {new_len}",
                          file=sys.stderr)
                    break

    # Output the patched init code (for deployment)
    print(f"\nPatched init code: {len(patched_init)} bytes", file=sys.stderr)
    sys.stdout.write("0x" + patched_init.hex())


if __name__ == "__main__":
    main()
