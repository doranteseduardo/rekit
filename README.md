# rekit — Binary Reverse Engineering Toolkit

Single binary, one pass. Point it at any ELF and get a full analysis report with everything you need to start reversing — or emulating — the target.

Built in C. Dependencies: `libcapstone-dev`, `libc`, `libm`. No Python, no frameworks.

## Build

```bash
# Install dependencies
sudo apt install libcapstone-dev   # Debian/Ubuntu
brew install capstone              # macOS

# Build
make
```

## Usage

```bash
# Full pipeline — one command, complete report
./rekit target.so

# Full pipeline + generate Unicorn emulation harness
./rekit target.so -g

# Full pipeline + export to all formats
./rekit target.so --json report.json --md report.md --ghidra annotations.py

# Interactive disassembly of a specific function
./rekit target.so -d 0x1dc374
./rekit target.so -d 0x1dc374 -n 100    # limit to 100 instructions

# Diff two versions of a binary
./rekit new.so --diff old.so

# All at once
./rekit target.so -g --json report.json --md report.md --ghidra annotations.py
```

## What it does

12 analysis phases run automatically in sequence:

| Phase | Module            | What it does                                                                                     |
| ----- | ----------------- | ------------------------------------------------------------------------------------------------ |
| 1     | Recon             | Format detection, SHA-256, file entropy                                                          |
| 2     | ELF parse         | Sections, segments, symbols, relocations, shared libraries                                       |
| 3     | Crypto scan       | Detect AES S-Box, SHA-256, RSA/EC OIDs, Chilkat, OpenSSL, PEM certs, PBKDF2/PBES2                |
| 4     | Strings           | Extract and classify strings (URLs, IPs, file paths, JNI, PEM, hex keys, Java classes)           |
| 5     | Disassembly       | Capstone-based call graph, function discovery, cross-references                                  |
| 6     | Emulation prep    | Categorise all external stubs, flag critical ones, detect anti-tamper/licensing functions        |
| 7     | Rodata extraction | Find hex blobs, base64 blobs, DER/ASN.1 structures in data sections                              |
| 8     | ASN.1 parse       | Recursively walk DER blobs, resolve OIDs by name, extract integers (iteration counts, key sizes) |
| 9     | Data flow         | Backward slice from call sites — trace which .rodata addresses are passed as arguments           |
| 10    | Crypto patterns   | Detect AES-CBC, RSA decrypt, ECDSA verify, HMAC, PBKDF2 pipelines from call sequences            |
| 11    | Report            | Coloured terminal output with all findings                                                       |
| 12    | Export            | JSON (scripting), Markdown (papers), Ghidra annotation script, Unicorn harness                   |

Plus:

- **Interactive disassembly** (`-d`): instruction-by-instruction output with symbol resolution, call annotation, branch colouring, and caller listing
- **Binary diff** (`--diff`): compare sections, crypto, symbols, and JNI entries between versions
- **Harness generation** (`-g`): emit a compilable C file with Unicorn setup, memory layout, BRK dispatch, and pre-wired stub handlers for all imports

## Architecture support

| Architecture  | Recon | Disassembly | Data flow | Harness |
| ------------- | ----- | ----------- | --------- | ------- |
| ARM64/AArch64 | ✓     | ✓           | ✓         | ✓       |
| ARM32         | ✓     | ✓           | —         | ✓       |
| x86_64        | ✓     | ✓           | —         | ✓       |
| x86 (32-bit)  | ✓     | ✓           | —         | ✓       |

ELF64 is fully supported. PE and Mach-O are detected but not deeply parsed.

## Example output

Against a 4.6 MB ARM64 Android `.so` with statically linked Chilkat crypto (the INE credential QR decoder):

```
Sections:       27 (with per-section entropy and X/W flags)
Relocations:    7,743 (1,071 internal, 183 external)
Crypto:         RSA XML key, 5 PEM certificates, Chilkat CkCrypt2/CkRsa/CkEcc
Functions:      2,048 discovered via call graph
Cross-refs:     4,096 extracted
Stubs:          183 needed (15 critical — malloc, memcpy, strlen, strcmp, etc.)
Anti-tamper:    24 functions flagged (checkRoot, isSafeEnvironment, isEmulator, etc.)
Rodata blobs:   128 (hex keys, base64 ciphertext, DER structures)
Time:           3.5 seconds
```

## Generated harness

The `-g` flag emits a self-contained C file (`harness_out/harness.c`) that:

- Initialises Unicorn Engine with the correct architecture
- Maps memory regions (binary, stack, heap, TLS, stubs, data, return trap)
- Loads the ELF into emulated address space
- Registers BRK+RET trampolines for all 183 external symbols
- Pre-fills handlers for critical functions (malloc, free, memcpy, memset, strlen, strcmp, etc.)
- Sets up the first JNI entry point with argument registers
- Includes interrupt handler, unmapped memory handler, and result capture

Build and run:

```bash
cc -O2 -o harness harness_out/harness.c -lunicorn -lm
./harness target.so
```

You fill in the target-specific logic: crypto overrides, data injection, result interpretation.

## Ghidra integration

The `--ghidra` flag emits a Python script that annotates the binary in Ghidra:

- Labels all JNI entry points
- Comments anti-tamper/licensing functions with bypass recommendations
- Marks crypto pipeline start/end points with step-by-step breakdown
- Annotates call sites with data flow information (.rodata sources)

Open your binary in Ghidra, then: Window → Script Manager → Run `rekit_annotations.py`.

## Project structure

```
rekit/
├── Makefile
├── README.md
├── include/
│   └── rekit.h          Core types, structures, module interfaces
└── src/
    ├── main.c           Entry point, CLI, pipeline orchestration
    ├── util.c            SHA-256, entropy, notes
    ├── recon.c           Format detection, ELF parsing, crypto scan, strings
    ├── disasm.c          Capstone disassembly, call graph, cross-references
    ├── emu.c             Emulation preparation, stub categorisation
    ├── report.c          Coloured terminal report
    ├── rodata.c          Rodata blob extraction (hex, base64, DER)
    ├── asn1parse.c       ASN.1/DER recursive parser with OID database
    ├── dataflow.c        Backward data flow (ADRP+ADD tracing)
    ├── cryptopat.c       Crypto pipeline pattern matching
    ├── harness.c         Unicorn harness code generator
    ├── idisasm.c         Interactive function disassembly
    └── export.c          JSON, Markdown, Ghidra script, binary diff
```

## Background

This toolkit grew out of the reverse engineering work on Mexico's INE electoral credential QR codes, where a 4.6 MB ARM64 `.so` with 1,071 internal functions, 183 external dependencies, and a 7-layer cryptographic pipeline (AES-CBC-256, RSA-8192, ECDSA, NEON key derivation) needed to be fully emulated via Unicorn Engine. The manual reconnaissance phase — identifying the crypto surface, cataloguing stubs, finding entry points, tracing data flow — took hours. This tool does it in seconds.
