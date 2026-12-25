#!/usr/bin/env bash
set -euo pipefail

# QuickJS 2025-04-26 packs four byte-sized opcodes into an int. OP_neq
# occupies the high byte in typeof comparisons. Shift unsigned to avoid
# signed overflow, then restore the int expected by code_match's va_arg.
source_file="${1:?quickjspp source directory required}/quickjs/quickjs.c"
sed -i '/^#define M4(op1, op2, op3, op4)/s/((op4) << 24)/(int)((uint32_t)(op4) << 24)/' "$source_file"
