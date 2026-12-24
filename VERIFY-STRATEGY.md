# One file, seven readers

**The security boundaries a Mach-O crosses on Apple's operating systems, and what `fashion verify` names.**

A Mach-O is never read once. Between the disk and its first instruction it is parsed by the kernel, by AMFI, by dyld,
by Security.framework, by Rosetta when the code is x86_64, and by Gatekeeper when the file came from somewhere else.
Each reader was written for its own job, and each has its own idea of a valid file. They disagree.

Every disagreement is a security boundary that does not line up with its neighbor. A file can be valid to the reader
that judges it and something else to the reader that runs it. That gap is where a signature survives a change, where
a scanner hashes one program while the kernel runs another, and where "valid on disk" stops meaning much.

This document maps those readers: what each one reads, what it refuses, what it never looks at, and where two of
them part ways. It is also the reasoning behind `fashion verify`, which names what is odd about a Mach-O, one line
per finding, and prints nothing for a file with nothing odd. The rules live in `Sources/fashion/MachO/Verifier.swift`
and `Signer.swift`. The tests in `Tests/fashionTests/Commands/VerifierTests.swift` craft every condition and pin
every line.

**Where and when.** This work was read and run on macOS on Apple silicon, with x86_64 files run under Rosetta:
macOS 27.2 (26B118) in October 2026, then macOS 27.3.1 (26C91) and the 27.4 beta (26D5036l) in December 2026. A rule
read in another build names that build. iOS and its siblings run the same kernel, dyld and AMFI code under a
stricter policy. Where this work met that policy, the text notes it. Nothing was tried on those systems.

**Three kinds of evidence.** Each claim rests on one of these, and the text names which:

| Evidence | Meaning                                                                                                          |
|:---------|:-----------------------------------------------------------------------------------------------------------------|
| source   | Apple publishes the source, and it was read: xnu, dyld, Security                                                 |
| binary   | no source is published for that version, so the shipped binary was read: its strings first, then the code in IDA |
| tried    | a crafted file was handed to the reader, and its answer was recorded                                             |

## Contents

- [1. The idea in one page](#1-the-idea-in-one-page)
- [2. The map: seven readers](#2-the-map-seven-readers)
- [3. Method: the readers are the oracle, not any tool](#3-method-the-readers-are-the-oracle-not-any-tool)
- [4. What integrity means: five layers](#4-what-integrity-means-five-layers)
- [5. Where the readers disagree](#5-where-the-readers-disagree)
- [6. The rules](#6-the-rules)
  - [Universal files](#universal-files)
  - [Load-command table](#load-command-table)
  - [Segments and sections](#segments-and-sections)
  - [Entry point](#entry-point)
  - [`__LINKEDIT`](#__linkedit)
  - [Padding](#padding)
  - [Code signature](#code-signature)
  - [The signer](#the-signer)
- [7. Evasion techniques, and the reader each one defeats](#7-evasion-techniques-and-the-reader-each-one-defeats)
- [8. How `verify` is built](#8-how-verify-is-built)
- [9. Calibration: what the rules find](#9-calibration-what-the-rules-find)
- [10. The readers up close](#10-the-readers-up-close)
- [11. The boundaries move](#11-the-boundaries-move)
- [12. Beyond naming: a canonical digest](#12-beyond-naming-a-canonical-digest)
- [13. What this document does not cover](#13-what-this-document-does-not-cover)
- [14. Sources](#14-sources)
- [Glossary](#glossary)

**Where to start.**

| If you want                                                          | Read             |
|:---------------------------------------------------------------------|:-----------------|
| the idea, in ten minutes                                             | sections 1 and 2 |
| the cases where two readers give two answers                         | section 5        |
| the exact rule a reader enforces, and what happened at launch        | section 6        |
| what an adversary does with all this, and what was found in the wild | sections 7 and 9 |
| what changed in the latest macOS builds                              | section 11       |

## 1. The idea in one page

### "Valid" is a verdict, not a property

Ask three readers about one file and you can get three answers. Four files this work crafted:

| The file                                                                                  | `codesign`, asked to verify                                                                           | The kernel and AMFI                                                | Gatekeeper          |
|:------------------------------------------------------------------------------------------|:------------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------|:--------------------|
| A program signed ad hoc, with one bit cleared in its code directory: the main-binary flag | "valid on disk", "satisfies its Designated Requirement"                                               | killed at exec (macOS 27.4 beta)                                   |                     |
| A program signed with a self-signed certificate that carries Developer ID's markers       | "valid on disk", "satisfies its Designated Requirement"                                               | runs                                                               | `spctl`: "rejected" |
| `/bin/ls` with a SHA-384 code directory that anyone added                                 | "valid on disk", "satisfies its Designated Requirement", the identifier read from the added directory | the kernel takes the added directory as its best (source, not run) |                     |
| A program whose `ncmds` stops before its `LC_CODE_SIGNATURE`                              | "valid on disk"                                                                                       | the kernel reads `ncmds` commands and finds no signature           |                     |

The first file is passed by the tool that vouches for code, and killed by the system that runs it. The second is the
reverse: it runs, and the only reader that objects is asked only about files from elsewhere. The third carries
Apple's signature over a directory that the kernel does not judge by. The fourth is signed and unsigned at once.

None of these readers is wrong. Each answers its own question:

| Reader             | The question it answers                                               |
|:-------------------|:----------------------------------------------------------------------|
| Kernel             | Can I map this, and does each page match its hash when it is touched? |
| AMFI               | May this code run here, with these entitlements?                      |
| dyld               | Can I bind this image and the libraries it names?                     |
| Security.framework | Does this signature hold, and who made it?                            |
| Rosetta            | Where is the x86_64 code I must translate?                            |
| Gatekeeper         | Should the user be asked before the first launch?                     |
| Static tools       | What is in this file?                                                 |

### Seven patterns behind the disagreements

Nearly every disagreement in this document is one of seven patterns. Section 5 lists the cases under each.

1. **One table, a count and a size.** `ncmds` counts the load commands and `sizeofcmds` sizes them. `nfat_arch`
   counts the slices, and the table has room for more. One reader walks the count, another the size.
2. **First, last or best.** Two signatures, several code directories, two entries for one slot: each reader picks
   one, and not the same one.
3. **Now or later.** Security hashes the pages as soon as it is asked. The kernel hashes a page when it is first
   touched.
4. **Structure or policy.** `codesign` checks that a signature holds. Whether the signer may run code here is
   AMFI's question, and whether the user should be warned is Gatekeeper's.
5. **Two descriptions of the same bytes.** A section's offset and its segment's. The fat table's CPU type and the
   slice header's. The entitlements in XML and in DER.
6. **Bytes nobody reads.** Padding, tails and gaps that no reader accounts for.
7. **One reader, two architectures.** The kernel enforces on arm64 what it lets pass on x86_64.

A rule is also true of a build, not of the platform. Three of the rules here are younger than macOS 27.0
(section 11).

### What `verify` does about it

Two questions drive the design:

1. What does "a Mach-O's integrity" mean, and which strategies check it?
2. Which techniques does malware use to evade static tools, and does `verify` name every one of them?

The answer to the first is five layers (section 4). The answer to the second is a catalogue of thirty-one techniques
(section 7), each tied to the reader it defeats and to the rule that names it (section 6). Most of them survive an
ad-hoc signature: the file is "valid on disk" to `codesign` while it carries hidden data, an inserted library, a
desynced code section or a hidden slice.

`verify` models each reader and prints one line for each of three things:

- what a reader refuses, in that reader's own words;
- what two readers read differently;
- bytes that no reader accounts for.

The numbers behind it:

|           |                                                                              |
|----------:|:-----------------------------------------------------------------------------|
|       108 | rules examined, 103 of them named and 5 left out with the reason (section 6) |
|        31 | evasion techniques, each named by a rule (section 7)                         |
|     4,216 | slices of the OS swept: 363 lines, all true of the files (section 9)         |
|    27,967 | slices of third-party software swept                                         |
| 3,080,217 | files of a malware corpus swept: 242,536 lines over 145,207 files            |

## 2. The map: seven readers

### 2.1 From the disk to the first instruction

The path of an executable, with the reader at each step and the function that does the reading:

```text
   bytes on disk
        |
        v   execve, posix_spawn
 +-- KERNEL (xnu) ---------------------------------------------------------------------------------+
 |  1  image activator     a universal file: one slice is picked    fatfile_validate_fatarches     |
 |  2  Mach-O loader       the header, ncmds load commands,         parse_machfile, load_segment   |
 |                         the segments mapped                                                     |
 |  3  code signature      the superblob's index, every code        load_code_signature,           |
 |                         directory it lists                       cs_validate_csblob             |
 |  4  AMFI, first call    who signed? which entitlements?          _vnode_check_signature:        |
 |                                                                  trust cache, or amfid,         |
 |                                                                  which asks Security            |
 |  5  dynamic linker      /usr/lib/dyld mapped beside the image    load_dylinker                  |
 |  6  AMFI, second call   signed at all? a main binary?            _cred_label_update_execve      |
 +-------------------------------------------------------------------------------------------------+
        |
        v   the first instruction: dyld's
 +-- DYLD -----------------------------------------------------------------------------------------+
 |  7  the header again, by dyld's own validators: load commands, segments, sections.              |
 |     Each library it maps goes back through steps 3 and 4.                                       |
 +-------------------------------------------------------------------------------------------------+
        |
        v   main
 +-- KERNEL, LATER --------------------------------------------------------------------------------+
 |  8  each page, the first time it is touched: its hash against its slot       cs_validate_page   |
 +-------------------------------------------------------------------------------------------------+

 Beside the path:

   ROSETTA      x86_64 code on Apple silicon. Its runtime parses the image itself before it translates.
   GATEKEEPER   syspolicyd, when a launch calls for an assessment: the quarantine attribute, first of all.
   SECURITY     whenever someone asks: codesign, amfid and syspolicyd all call SecStaticCode.
```

Three things in this picture matter for everything that follows.

- **The kernel never reads the whole file.** It reads the header, the commands the count gives, and the signature's
  index. The code itself is checked page by page, later, and only the pages that are touched.
- **AMFI is called twice**, through the kernel's policy hooks (MACF). Once when the signature is loaded
  (`_vnode_check_signature`, step 4), and again before the process starts (`_cred_label_update_execve`, step 6). The
  second call is where a program not signed as a main binary is killed (section 10.3).
- **Security is not on the path by itself.** It is a library. What it concludes matters when `amfid` or `syspolicyd`
  asks it, and what `codesign` prints is the same library answering a person.

### 2.2 The readers at a glance

| Reader           | Its code                                                                                            | What it reads                                                                                                                                                                  | How it refuses                                                                                  | How to ask it                                                                   |
|:-----------------|:----------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:------------------------------------------------------------------------------------------------|:--------------------------------------------------------------------------------|
| **Kernel**       | xnu: `kern_exec.c`, `mach_fat.c`, `mach_loader.c`, `ubc_subr.c`                                     | the fat table as `nfat_arch` counts it; `ncmds` load commands; the segments; the whole signature index; each page, later                                                       | an `errno` from `execve` (8, 86, 88), or a kill                                                 | `posix_spawn` the file, and read the `errno` or the signal                      |
| **AMFI**         | the AppleMobileFileIntegrity kext; `amfid`; `AMFIPathValidator_macos` in userland; CoreEntitlements | who signed; the entitlements in their DER form; the main-binary flag                                                                                                           | a kill at exec, exit 137, and a line in the kernel log: "AMFI: hook..execve() killing …"        | run the file                                                                    |
| **dyld**         | `/usr/lib/dyld`                                                                                     | the header again; `ncmds` commands; segments and sections; the layout of `__LINKEDIT`, which it does not enforce at launch for a main executable; one fat entry past the count | it aborts the launch with a message                                                             | `dyld_info -validate_only`, or launch and read the message                      |
| **Security**     | Security.framework: `SecStaticCode`, `MachO`, `Universal`, the CMS decoder                          | the fat table and one entry more; the `sizeofcmds` bytes of commands, as far as it needs them; slot 0 and the alternates; the CMS blob                                         | an `errSecCS…` status. `codesign` prints "invalid signature" or "invalid or unsupported format" | `codesign -v -v --strict`, and whether `codesign -s -` accepts to sign the file |
| **Rosetta**      | `/usr/libexec/rosetta/runtime`                                                                      | the x86_64 image, by its own parser, sections included                                                                                                                         | "rosetta error: …", and no launch                                                               | run the x86_64 file on Apple silicon                                            |
| **Gatekeeper**   | `syspolicyd`: `PolicyScanner`                                                                       | the signer's chain against five requirements, one of them a notarization ticket looked up by cdhash                                                                            | "rejected"                                                                                      | `spctl -a -t exec`                                                              |
| **Static tools** | `otool`, `lipo`, `file`, disassemblers, YARA, `fashion`                                             | whatever their author chose                                                                                                                                                    | they do not refuse: they show                                                                   | compare what they show with what the loaders do                                 |

Six readers decide. The seventh only looks, and that is its weakness: where a tool's parse differs from a loader's,
the difference is an evasion.

### 2.3 The file, and who reads each part

```text
 a universal file                    who reads it
 +------------------------------+
 | fat header: nfat_arch        |    kernel: nfat_arch entries
 | fat_arch entries             |    dyld, Security: one entry more, when it names arm64
 +------------------------------+
 | padding                      |    Security alone: "non-zero gap byte"
 +------------------------------+
 | slice                        |
 |   mach_header                |    every reader
 |   load commands              |    kernel, dyld: ncmds commands
 |                              |    Security: the sizeofcmds bytes, lazily
 |   header pad                 |    no reader
 |   __TEXT    sections         |    the kernel maps the segment
 |   __DATA    sections         |    static tools read the sections; so does Rosetta
 |   gaps and tails             |    no reader
 |   __LINKEDIT                 |
 |     symbol and fixup tables  |    dyld
 |     gaps between tables      |    no reader
 |     code signature           |    kernel: every entry of its index
 |                              |    Security: slot 0, then the alternates up to the first gap
 +------------------------------+
 | bytes past the image         |    no loader maps them. Security's strict validation refuses them
 +------------------------------+
```

Every "no reader" in this picture is room for a payload. A signature made afterwards covers that room and vouches
for it: the file is "valid on disk" with the payload inside.

### 2.4 The signature in one picture

```text
 superblob 0xfade0cc0             an index of (slot, offset) entries, then the blobs

   slot 0         code directory 0xfade0c02      the identifier, the flags, the team, the code limit;
                                                 one hash per page of code; one hash per sealed blob
   slot 0x1000+   alternate code directories     the same code under another hash type
   slot 2         requirements
   slot 5, 7      entitlements                   XML under 0xfade7171, DER under 0xfade7172
   slot 8 to 11   launch and library constraints 0xfade8181
   slot 0x10000   CMS signature                  under a wrapper 0xfade0b01

 cdhash           the hash of one code directory: the identity of the code, wherever it is looked up
```

Three joints in this structure carry most of the signature rules.

- **The CMS blob signs slot 0, and nothing else.** The other directories are bound to it only by two attributes the
  signer may write, the hash agility. A signer that wrote neither binds nothing.
- **Readers judge by the best directory, not by slot 0.** The flags, the team identifier and the sealed blobs are
  read from the directory that ranks first. Security and the kernel rank almost alike, and not quite.
- **The entitlements exist twice.** `codesign` writes them in XML and in DER. AMFI reads the DER form.

The glossary at the end defines the terms used here.

## 3. Method: the readers are the oracle, not any tool

No tool's opinion counts as the truth here, `codesign`'s included. A rule exists because a reader enforces it, or
because two readers read the same bytes differently. So every rule is tied to a reader. It is read in the source
where Apple publishes it, or in the binary where it does not, and it is tried by running a crafted file.

| Reader                                                                                                                                                    | Source read                                                                                                                                              | How it was tried                                                        |
|:----------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------|:------------------------------------------------------------------------|
| Kernel, `parse_machfile` / `load_segment` / `fatfile_validate_fatarches`                                                                                  | xnu-12377.121.6 `bsd/kern/mach_loader.c`, `mach_fat.c`, `kern_exec.c`, `ubc_subr.c`                                                                      | `posix_spawn` of each file: `errno`, or the signal that killed it       |
| dyld, `validSegments` / `validMain` / `validEmbeddedPaths` / `isValidLinkeditLayout` / `FatFile::isValidSlice`                                            | dyld-1378 `common/MachOFile.cpp`, `MachOAnalyzer.cpp`, `MachOLoaded.cpp`, `mach_o/Image.cpp`; the 26B118 dyld's strings for its newer `Header` validator | `dyld_info -validate_only`, and dyld's own abort message at launch      |
| Security, `MachO::validateStructure` / `Universal::Universal` / `SecStaticCode::validateExecutable` / `verifySignature` / `CodeDirectory::checkIntegrity` | Security-61901.120.67 `macho++.cpp`, `StaticCode.cpp`, `codedirectory.cpp`, `machorep.cpp`, `reqinterp.cpp`, `legacydevid.cpp`                           | `codesign -v -v --strict`, and whether `codesign -s -` accepts the file |
| Rosetta, `/usr/libexec/rosetta/runtime`                                                                                                                   | its own strings (no source)                                                                                                                              | the `rosetta error:` it prints                                          |
| Gatekeeper and AMFI: syspolicyd's `PolicyScanner`, libmis's `AMFIPathValidator_macos` behind `AMFIExecutionPreflight`                                     | the 26B118 binaries, decompiled (section 10.2)                                                                                                           | `spctl -a -t exec`, and running a self-signed or entitled binary        |

The table has no row for the static tools, `otool`, `lipo`, `file`, disassemblers, YARA, and `fashion` itself.
They are not asked: they are compared with the loaders.

### What becomes a line

| What was found                                        | What `verify` does                                                                                        |
|:------------------------------------------------------|:----------------------------------------------------------------------------------------------------------|
| The kernel refuses the file outright                  | the parser refuses it in red, before the verifier sees the image (`ParserError`, as hash mode reports it) |
| Another reader refuses it, and the parser does not    | a line, in that reader's words                                                                            |
| No reader refuses it, but a researcher wants it named | a line too                                                                                                |

### Three populations keep the rules honest

A line must be true of the file, not of the toolchain. So the rules were calibrated against three populations
(section 9 has the numbers):

- **the OS**: every slice under `/usr/bin`, `/bin`, `/sbin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`,
  `/System/Library/Frameworks`, `/System/Library/PrivateFrameworks` and `/System/Applications`, 4,216 slices;
- **third-party software**: `/Applications`, Homebrew and `/usr/local`, 27,967 slices;
- **a malware corpus**: 3,080,217 files.

Section 8 lists the rules that were dropped or narrowed because they fired on the toolchain's own output.

## 4. What integrity means: five layers

The strategies stack. Each layer answers a different question and reads a different amount of the file.

1. **Would it load?** The loaders' own rules: header, load-command table, segments, fat table. The parser already
   refuses the kernel's hard rules in red. Everything a loader refuses but the parser accepts is a line, in that
   loader's words. Headers only.
2. **Does it agree with itself?** Fields that describe the same bytes twice must agree: `ncmds` and `sizeofcmds`,
   the fat table and each slice's header, a section's address and its file offset, a table's range and the segment it
   lives in, an entry point and the segment it lands in. A disagreement is the definition of a parser differential:
   one reader believes one field, another the other. Headers only.
3. **Is it all accounted for?** Every byte of the file either belongs to a segment's mapped content, a table a load
   command references, the signature, or padding the linker wrote as zeros. Bytes nobody references that are not zero
   are a payload or a watermark: the header pad, section and segment tails, the gaps between segments, between fat
   slices, inside `__LINKEDIT` between tables, and past the image. None of these is non-zero in any of the OS's 4,216
   slices. Reads the padding only.
4. **Does the signature vouch for it, and who signed?** The code directory's slots against the pages
   (`validateExecutable`), its special slots against the blobs they seal (requirements, entitlements, DER
   entitlements), the code limit against where the signature starts, and what the signature declares of itself: ad hoc,
   linker signed, entitled to opt out of hardening. Reads the signed extent once. Then the signer: the CMS blob
   verified over the directory as Security verifies it, and the certificate chain classed as Gatekeeper and AMFI
   class it (section 10.2).
5. **Is the identity stable?** What `fashion` hashes for: the digests that collapse the copies an adversary makes.
   The techniques of layer 3 are exactly the free space an adversary has to make one sample many without changing
   what loads: a canonical form would zero it (section 12).

Layers 1 and 2 are where the readers of section 2 meet. Layer 3 is where almost none of them looks: Security alone
reads the fat padding, and its strict validation the bytes past the image.

## 5. Where the readers disagree

Section 6 is the reference: every rule, its authority and what happened at launch. This section is the short
version. It lists the constructs for which two readers give two answers, under the seven patterns of section 1. Each
row ends with the rule that names it.

In the tables, **blind** means the reader does not read those bytes at all. An empty cell means the reader is not
concerned, or was not asked.

### Pattern 1: one table, a count and a size

| The construct                                                            | Kernel                                     | dyld                   | Security (`codesign`)                                        | Others                                                                | Rule                                                      |
|:-------------------------------------------------------------------------|:-------------------------------------------|:-----------------------|:-------------------------------------------------------------|:----------------------------------------------------------------------|:----------------------------------------------------------|
| `ncmds` stops before the end of the table, and hides `LC_CODE_SIGNATURE` | walks `ncmds` commands: finds no signature | walks `ncmds` commands | walks the `sizeofcmds` bytes: "valid on disk"                | Rosetta: "sizeofcmds is incorrect"                                    | [LC-01](#lc-01-ncmds-short-of-the-table)                  |
| Bytes in the table after the last command                                | blind                                      | blind                  | `codesign --verify` passes: its walk is lazy and stops early | `codesign_allocate`: "inconsistent sizeofcmds field". Rosetta refuses | [LC-03](#lc-03-bytes-in-the-table-after-the-last-command) |
| A fat table with one arm64 entry more than `nfat_arch` counts            | blind: it picked x86_64                    | loads the hidden slice | sees two slices                                              | `lipo -archs` prints both, `file` prints one                          | [UF-01](#uf-01-an-arm64-slice-hidden-past-the-table)      |

### Pattern 2: first, last or best

| The construct                                              | Kernel                                                                                        | dyld                       | Security (`codesign`)                                                                              | Others                                        | Rule                                                                                                                             |
|:-----------------------------------------------------------|:----------------------------------------------------------------------------------------------|:---------------------------|:---------------------------------------------------------------------------------------------------|:----------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------|
| Two `LC_CODE_SIGNATURE` commands                           | takes the first                                                                               | "multiple … load commands" | `codesign --remove-signature` strips the last                                                      | Rosetta refuses: "multiple LC_LOAD_SIGNATURE" | [LC-06](#lc-06-a-linkedit-command-given-twice)                                                                                   |
| Several code directories, where the CMS signs slot 0 alone | judges by the best ranked                                                                     |                            | verifies the CMS over slot 0 and judges by the best: "valid on disk" when the signer bound nothing |                                               | [CS-15](#cs-15-a-best-directory-that-nothing-binds)                                                                              |
| Two code directories of one hash type                      | refuses when the second meets the first as its best so far, and takes it after a stronger one |                            | `loadCodeDirectories` throws: "invalid or unsupported format for signature"                        |                                               | [CS-11](#cs-11-two-code-directories-of-one-hash-type), [CS-16](#cs-16-two-directories-of-one-hash-type-as-the-kernel-ranks-them) |
| A code directory past a gap in the alternates              | validates every entry, and ranks it with the others                                           |                            | never loads it                                                                                     |                                               | [CS-14](#cs-14-the-index-as-the-kernel-walks-it)                                                                                 |
| A SHA-512 code directory                                   | knows no such hash type: refuses the signature                                                |                            | ranks it first                                                                                     |                                               | [CS-19](#cs-19-a-sha-512-code-directory)                                                                                         |

### Pattern 3: now or later

| The construct                       | Kernel                                                  | dyld                                                        | Security (`codesign`)              | Others                          | Rule                                                 |
|:------------------------------------|:--------------------------------------------------------|:------------------------------------------------------------|:-----------------------------------|:--------------------------------|:-----------------------------------------------------|
| Code changed after signing          | kills when the page is touched                          |                                                             | stops at the first page that fails | hash mode lists every page      | [CS-03](#cs-03-code-that-does-not-hash-to-its-slots) |
| A code limit short of the signature | leaves the pages past the limit unsigned: ran on x86_64 | "code signature does not cover entire file up to signature" | "invalid or unsupported format"    |                                 | [CS-04](#cs-04-a-code-limit-short-of-the-signature)  |
| Bytes appended past the image       | never reads them                                        |                                                             | strict validation refuses them     | a signed image keeps its cdhash | [PD-03](#pd-03-bytes-appended-after-the-image)       |

### Pattern 4: structure or policy

| The construct                                     | Kernel and AMFI                                      | Security (`codesign`)                                                            | Gatekeeper                        | Rule                                                      |
|:--------------------------------------------------|:-----------------------------------------------------|:---------------------------------------------------------------------------------|:----------------------------------|:----------------------------------------------------------|
| A self-signed chain with Developer ID's markers   | runs                                                 | `codesign -v` passes; `codesign -vv` adds "satisfies its Designated Requirement" | "rejected"                        | [SN-08](#sn-08-a-chain-outside-the-apple-roots)           |
| A development or submission certificate           | AMFI accepts it: runs                                |                                                                                  | no requirement for it: "rejected" | [SN-09](#sn-09-a-development-or-submission-certificate)   |
| Restricted entitlements under an ad-hoc signature | AMFI kills at exec                                   |                                                                                  |                                   | [SN-13](#sn-13-entitlements-amfi-reserves)                |
| An executable not flagged as a main binary        | AMFI kills at exec, from the 27.4 beta on            | "valid on disk"                                                                  |                                   | [CS-02](#cs-02-an-executable-not-signed-as-a-main-binary) |
| DER entitlements in a form AMFI refuses           | the kernel checks the blob's magic alone; AMFI kills | `codesign -d --entitlements -` decodes a nested SET that AMFI kills              |                                   | [CS-26](#cs-26-der-entitlements-as-amfi-reads-them)       |
| A CMS blob with its content attached              |                                                      | the decoder reports a valid signer; `verifySignature` refuses from 27.3.1 on     |                                   | [SN-03](#sn-03-a-cms-blob-with-content-attached)          |
| A CMS blob with two signers                       |                                                      | `verifySignature` refuses since 27.2; 27.0 asked about the first signer alone    |                                   | [SN-02](#sn-02-more-or-fewer-than-one-signer)             |

### Pattern 5: two descriptions of the same bytes

| The construct                                                                      | Kernel                                 | dyld                                          | Security (`codesign`)                                      | Others                                                                      | Rule                                                                   |
|:-----------------------------------------------------------------------------------|:---------------------------------------|:----------------------------------------------|:-----------------------------------------------------------|:----------------------------------------------------------------------------|:-----------------------------------------------------------------------|
| A section whose file offset does not match its address                             | maps the segment, not the section      |                                               | "valid on disk" when signed                                | static tools read the section. Rosetta translates from the section: crashed | [SG-08](#sg-08-a-section-whose-file-offset-does-not-match-its-address) |
| A fat entry whose CPU type is not the slice header's                               | `EBADARCH`: errno 86                   | "cpu type in slice does not match fat header" |                                                            | `file` reports arm64e for an arm64 slice                                    | [UF-03](#uf-03-a-slice-labelled-as-another-cpu)                        |
| A code directory Security can load and the kernel cannot: too short, another magic | refuses the signature: killed on arm64 |                                               | loads it: `codesign -vvv --strict` reports "valid on disk" |                                                                             | [CS-13](#cs-13-a-code-directory-only-security-loads)                   |
| Entitlements whose XML and DER forms differ                                        |                                        |                                               |                                                            | AMFI reads the DER form                                                     | [CS-26](#cs-26-der-entitlements-as-amfi-reads-them)                    |

### Pattern 6: bytes nobody reads

| The construct                                                            | Kernel        | dyld  | Security (`codesign`)                                 | Rule                                                         |
|:-------------------------------------------------------------------------|:--------------|:------|:------------------------------------------------------|:-------------------------------------------------------------|
| Non-zero bytes between the fat table and the slices                      | does not look |       | "non-zero gap byte": `codesign -s -` refuses the file | [UF-05](#uf-05-bytes-in-the-padding)                         |
| Non-zero bytes in the header pad, or after the last section of a segment | blind         | blind | "valid on disk" when signed afterwards                | [PD-01](#pd-01-bytes-that-no-section-covers)                 |
| Non-zero bytes between two segments                                      | blind         | blind |                                                       | [PD-02](#pd-02-bytes-between-two-segments)                   |
| Non-zero bytes in `__LINKEDIT` that no table references                  | blind         | blind | "valid on disk" when signed afterwards                | [LE-03](#le-03-bytes-in-__linkedit-that-no-table-references) |
| `mach_header_64.reserved`                                                | no reader     |       |                                                       | [SG-19](#sg-19-a-non-zero-reserved-field)                    |

### Pattern 7: one reader, two architectures

| The construct                          | On arm64                                         | On x86_64                          | Rule                                                  |
|:---------------------------------------|:-------------------------------------------------|:-----------------------------------|:------------------------------------------------------|
| No signature                           | the kernel refuses: killed                       | runs                               | [CS-01](#cs-01-an-arm64-image-without-a-signature)    |
| No `MH_PIE`                            | the kernel refuses: killed                       | runs, without ASLR                 | [LC-26](#lc-26-an-executable-without-mh_pie)          |
| A segment both writable and executable | mapped with execute turned off                   | ran, unsigned                      | [SG-17](#sg-17-a-writable-and-executable-segment)     |
| `LC_UNIXTHREAD` and no `LC_MAIN`       | dyld halts: "main executable has no entry point" | enters by the command              | [EP-03](#ep-03-lc_unixthread-and-its-program-counter) |
| A static executable                    |                                                  | the kernel runs it, on x86_64 only | [LC-27](#lc-27-a-static-executable)                   |

### What the patterns add up to

A file that wants to look valid and behave otherwise picks a pair of readers and a pattern. The pairs that matter
most:

- **Security against the kernel.** `codesign` is how a person, a build system or a scanner asks whether code is
  signed. The kernel and AMFI decide what runs. Patterns 1, 2, 4 and 5 all hold cases where the first passes a file
  that the second reads differently.
- **Static tools against every loader.** A tool reads sections, the first slice, the fields it finds convenient.
  The loaders map segments and choose slices by CPU. Patterns 1 and 5 are where a disassembler shows other code
  than the code that runs.
- **Everyone against nobody.** Pattern 6 needs no disagreement at all. The bytes are simply unread, and a signature
  made afterwards covers them.

## 6. The rules

This is the reference: 108 rules in eight groups, in the order of the file itself, from the universal header
to the signer. Each group opens with what its readers do, then an index, then one entry per rule.

How to read an entry:

- the **text under the title** is the rule: the condition `verify` looks for;
- **Who decides** names the reader that enforces it, the function, and its message in quotes. "live dyld" marks a
  rule read in the strings of the dyld of the 26B118 shared cache, whose `Header` validator the published dyld-1378
  sources do not show yet (section 10.1). "research" marks a rule no reader enforces, and a researcher wants named;
- **Tried** is what happened when a crafted file with the condition ran. An entry without it has no launch on record;
- **(not named)** in a title marks a rule that was examined and left out. Its entry gives the reason.

Each index has a **Readers** column: the readers the entry cites. Two words there are not readers. "research" marks
a rule that no reader enforces. "identity" marks a line that names who signed, or how.

### Universal files

A universal file is a table of slices in front of the slices themselves. The table is big-endian, whatever the
slices are. Three readers read it three ways: the kernel reads the `nfat_arch` entries the header counts, dyld and
Security read one entry more when it names arm64, and Security alone looks at the padding.

| Rule                                                      | What it names                             | Readers                |
|:----------------------------------------------------------|:------------------------------------------|:-----------------------|
| [UF-01](#uf-01-an-arm64-slice-hidden-past-the-table)      | An arm64 slice hidden past the table      | kernel, dyld, Security |
| [UF-02](#uf-02-two-slices-for-one-cpu)                    | Two slices for one CPU                    | kernel                 |
| [UF-03](#uf-03-a-slice-labelled-as-another-cpu)           | A slice labelled as another CPU           | kernel, dyld           |
| [UF-04](#uf-04-a-slice-not-aligned-to-its-page)           | A slice not aligned to its page           | dyld                   |
| [UF-05](#uf-05-bytes-in-the-padding)                      | Bytes in the padding                      | Security               |
| [UF-06](#uf-06-a-64-bit-universal-header)                 | A 64-bit universal header                 | kernel, Security       |
| [UF-07](#uf-07-a-universal-magic-in-the-other-byte-order) | A universal magic in the other byte order | kernel, dyld, Security |
| [UF-08](#uf-08-a-universal-file-inside-a-slice)           | A universal file inside a slice           | kernel                 |
| [UF-09](#uf-09-more-slices-than-the-readers-take)         | More slices than the readers take         | kernel                 |

#### UF-01 An arm64 slice hidden past the table

An arm64 slice hidden past the table: `nfat_arch` entries plus one, when that one names arm64 (`lipo -hideARM64`),
past a count of none too; the line names who finds it, and one whose range does not hold is refused red, as dyld
refuses the file

- **Who decides:**
  - dyld `forEachSlice` "Look for one more slice", an exact `arm64` entry below 16 entries, which `Universal::valid`
    checks like the others
  - Security `Universal::Universal` "Hack alert" 15001604, `mArchCount++`, any arm64 subtype
  - the kernel reads `nfat_arch` only
- **Tried:** ran: the kernel picked x86_64; dyld and codesign see two slices, `lipo -archs` prints both, `file` prints
  one

#### UF-02 Two slices for one CPU

Two slices of one `cputype`/`cpusubtype`

- **Who decides:** kernel `fatfile_validate_fatarches` → `LOAD_BADMACHO`
- **Tried:** `errno 88 Malformed Mach-o file`

#### UF-03 A slice labelled as another CPU

The table's `cputype`/`cpusubtype` not the slice header's

- **Who decides:**
  - dyld `isValidSlice` "cpu type in slice does not match fat header"
  - kernel `exec_mach_imgact` `EBADARCH`
- **Tried:** `errno 86 Bad CPU type`

#### UF-04 A slice not aligned to its page

A slice not aligned to its own page: 16 KiB for arm64, 4 KiB otherwise

- **Who decides:** dyld `isValidSlice` "slice is not page aligned" (`uses16KPages`)
- **Tried:** killed (unsigned arm64)

#### UF-05 Bytes in the padding

Padding between the table and slices, or between slices, not zero

- **Who decides:** Security `Universal::Universal` "non-zero gap byte", `mSuspicious`
- **Tried:** `codesign -s -` refuses the file; the kernel does not look

#### UF-06 A 64-bit universal header

`FAT_MAGIC_64`

- **Who decides:**
  - kernel `fatfile_validate_fatarches` `magic != FAT_MAGIC` → `LOAD_FAILURE`
  - Security treats it as a generic file
- **Tried:** `errno 8 Exec format error`

#### UF-07 A universal magic in the other byte order

A universal magic in the other byte order, `be ba fe ca` on disk

- **Who decides:**
  - Security `Universal::Universal` compares the magic as read with `FAT_MAGIC` and `FAT_CIGAM` alike and reads the
    table big-endian whichever it is: `codesign -dv` lists the slices
  - kernel `fatfile_validate_fatarches` and dyld take the big-endian magic alone, and `lipo -archs` reports "not a
    mach-o"

#### UF-08 A universal file inside a slice

A slice that is itself universal

- **Who decides:** kernel `parse_machfile` magic
- **Tried:** `errno 8`

#### UF-09 More slices than the readers take

More than 100 (Security) / 204 (dyld) slices; `fashion` stops at dyld's `kMaxSliceCount` 16: past it, a file whose
entries hold is named with its count, neither hashed nor verified as slices, where a Java class (0xCAFEBABE too) gets
no line

- **Who decides:** kernel `fatfile_validate_fatarches` reads as many entries as its page holds, 204 or 818, and runs
  one

### Load-command table

The load commands are the image's table of contents. Two header fields size the table: `ncmds` counts the commands
and `sizeofcmds` gives their bytes. The kernel and dyld walk the count. Security walks the bytes. Rosetta wants the
two to agree. Most rules of this group are a loader's own: a command given twice, a command missing, a string that
does not end.

| Rule                                                                          | What it names                                                  | Readers                         |
|:------------------------------------------------------------------------------|:---------------------------------------------------------------|:--------------------------------|
| [LC-01](#lc-01-ncmds-short-of-the-table)                                      | `ncmds` short of the table                                     | kernel, dyld, Security          |
| [LC-02](#lc-02-ncmds-past-the-table)                                          | `ncmds` past the table                                         | kernel, dyld                    |
| [LC-03](#lc-03-bytes-in-the-table-after-the-last-command)                     | Bytes in the table after the last command                      | kernel, dyld, Security, Rosetta |
| [LC-04](#lc-04-a-command-size-that-is-not-aligned)                            | A command size that is not aligned                             | dyld                            |
| [LC-05](#lc-05-a-segment-command-of-the-wrong-width)                          | A segment command of the wrong width                           | kernel                          |
| [LC-06](#lc-06-a-linkedit-command-given-twice)                                | A linkedit command given twice                                 | kernel, dyld, Security, Rosetta |
| [LC-07](#lc-07-two-versions-dynamic-linkers-or-entry-points-in-an-executable) | Two versions, dynamic linkers or entry points in an executable | kernel, dyld                    |
| [LC-08](#lc-08-a-dylib-command-given-twice)                                   | A dylib command given twice                                    | dyld                            |
| [LC-09](#lc-09-a-string-that-starts-inside-the-fields-of-its-command)         | A string that starts inside the fields of its command          | dyld                            |
| [LC-10](#lc-10-more-than-64-mib-of-load-commands)                             | More than 64 MiB of load commands                              | kernel, dyld, this tool         |
| [LC-11](#lc-11-a-signature-of-more-than-64-mib)                               | A signature of more than 64 MiB                                | kernel, Security, this tool     |
| [LC-12](#lc-12-symbol-and-fixup-commands-that-do-not-go-together)             | Symbol and fixup commands that do not go together              | dyld                            |
| [LC-13](#lc-13-no-symbol-table)                                               | No symbol table                                                | research                        |
| [LC-14](#lc-14-the-old-and-the-new-form-of-one-command-together)              | The old and the new form of one command together               | dyld                            |
| [LC-15](#lc-15-no-lc_uuid)                                                    | No `LC_UUID`                                                   | dyld                            |
| [LC-16](#lc-16-no-library-linked-at-all)                                      | No library linked at all                                       | dyld                            |
| [LC-17](#lc-17-lc_id_dylib-where-it-does-not-belong)                          | `LC_ID_DYLIB` where it does not belong                         | dyld                            |
| [LC-18](#lc-18-a-library-or-rpath-name-that-does-not-end)                     | A library or rpath name that does not end                      | dyld                            |
| [LC-19](#lc-19-a-dynamic-linker-other-than-the-system-one)                    | A dynamic linker other than the system one                     | kernel                          |
| [LC-20](#lc-20-mh_dyldlink-without-a-dynamic-linker)                          | `MH_DYLDLINK` without a dynamic linker                         | kernel                          |
| [LC-21](#lc-21-an-encrypted-image)                                            | An encrypted image                                             | kernel, dyld                    |
| [LC-22](#lc-22-an-unknown-cryptid)                                            | An unknown `cryptid`                                           | kernel                          |
| [LC-23](#lc-23-an-encrypted-range-of-no-bytes)                                | An encrypted range of no bytes                                 | kernel                          |
| [LC-24](#lc-24-an-encrypted-range-outside-every-segment)                      | An encrypted range outside every segment                       | kernel                          |
| [LC-25](#lc-25-lc_dyld_environment)                                           | `LC_DYLD_ENVIRONMENT`                                          | dyld                            |
| [LC-26](#lc-26-an-executable-without-mh_pie)                                  | An executable without `MH_PIE`                                 | kernel                          |
| [LC-27](#lc-27-a-static-executable)                                           | A static executable                                            | kernel, dyld                    |
| [LC-28](#lc-28-an-unknown-file-type)                                          | An unknown file type                                           | dyld                            |

#### LC-01 `ncmds` short of the table

`ncmds` fewer than the commands `sizeofcmds` holds: the loaders read `ncmds`, Security walks `sizeofcmds`; the
loaders' rules, the parser's kernel range rule among them, run over the `ncmds` commands alone, so a segment hidden
past them lying past the file is named here, not refused

- **Who decides:**
  - kernel and dyld walk `ncmds`
  - Security `MachOBase::nextCommand` walks the table
- **Tried:** signed after hiding its `LC_CODE_SIGNATURE`: "valid on disk" to codesign, Rosetta "sizeofcmds is
  incorrect"; native dyld would run it unsigned

#### LC-02 `ncmds` past the table

`ncmds` more than the table holds

- **Who decides:**
  - dyld "extends past sizeofcmds"
  - kernel `LOAD_BADMACHO`
- **Tried:** killed

#### LC-03 Bytes in the table after the last command

Bytes inside `sizeofcmds` past the last command that hold no command: the parser takes the table when its `ncmds`
commands fit, verify names the tail

- **Who decides:**
  - kernel and dyld walk `ncmds` commands
  - Security `MachOBase::nextCommand` is lazy and `MachO::MachO` stops at `__LINKEDIT`/`LC_SYMTAB`, so
    `codesign --verify` passes
  - `codesign_allocate` "inconsistent sizeofcmds field"
  - Rosetta "sizeofcmds is incorrect"
- **Tried:** ran (arm64, code slot 0 refreshed); dlopen loaded a dylib; Rosetta refused

#### LC-04 A command size that is not aligned

A `cmdsize` not a multiple of 4, not pointer sized on 64-bit

- **Who decides:**
  - dyld `forEachLoadCommand` "not multiple of 4"
  - live dyld "cmdsize is not pointer sized"
- **Tried:** ran; `dyld_info` flags it, launch did not

#### LC-05 A segment command of the wrong width

`LC_SEGMENT` in a 64-bit image, `LC_SEGMENT_64` in a 32-bit one

- **Who decides:** kernel "LC_SEGMENT command for the wrong ABI" `LOAD_BADMACHO`
- **Tried:** killed

#### LC-06 A linkedit command given twice

Two of `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_EXPORTS_TRIE`, `LC_DYLD_CHAINED_FIXUPS`,
`LC_SEGMENT_SPLIT_INFO`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`, `LC_CODE_SIGNATURE`, `LC_UUID`, `LC_VERSION_MIN_*`,
`LC_ENCRYPTION_INFO(_64)`

- **Who decides:**
  - dyld `getLinkEditLoadCommands` "multiple … load commands"
  - Rosetta "multiple LC_LOAD_SIGNATURE / LC_UUID"
  - the kernel takes the first signature blob, `codesign --remove-signature` the last
- **Tried:** two signatures: Rosetta refused; two symtabs: ran

#### LC-07 Two versions, dynamic linkers or entry points in an executable

Two of `LC_BUILD_VERSION`/`LC_VERSION_MIN_*`, `LC_LOAD_DYLINKER`, `LC_MAIN`/`LC_UNIXTHREAD`, in an executable

- **Who decides:**
  - kernel `found_version_cmd`, `dlp`, `thread_count` → `LOAD_BADMACHO`/`LOAD_FAILURE`
  - dyld "only one LC_MAIN or LC_UNIXTHREAD"
  - not named outside executables: zippered dylibs carry two `LC_BUILD_VERSION`, and the kernel's rule is for the
    executable it loads
- **Tried:** `LC_MAIN` + `LC_UNIXTHREAD`: killed

#### LC-08 A dylib command given twice

Two of `LC_ID_DYLIB`, `LC_ROUTINES`, `LC_ATOM_INFO`, `LC_FUNCTION_VARIANTS`, `LC_FUNCTION_VARIANT_FIXUPS`,
`LC_TARGET_TRIPLE`

- **Who decides:** live dyld "multiple LC_… load commands found"

#### LC-09 A string that starts inside the fields of its command

An `lc_str` starting inside its command's fixed fields, a dylib command's 24 bytes, the others' 12: named with the
offset

- **Who decides:** live dyld "string start offset too small"

#### LC-10 More than 64 MiB of load commands

More than 64 MiB of load commands

- **Who decides:** this tool's own limit, as the symbol names': refused red before the table is read. The kernel has
  no limit. dyld has one from macOS 27.4 on (26D5036l), far above this one: `UnsafeHeader::isMachO` and
  `isValidMachOStructure` take a `sizeofcmds` of 0x7fffffff or more for no Mach-O

#### LC-11 A signature of more than 64 MiB

A superblob declaring more than 64 MiB

- **Who decides:**
  - this tool's own limit, as the load commands': refused red before it is read, in hash mode as in `verify`
  - Security reads as many bytes as the length gives and the kernel maps as many as `LC_CODE_SIGNATURE` gives, a
    sparse file costing either the length in memory

#### LC-12 Symbol and fixup commands that do not go together

`LC_DYSYMTAB` without `LC_SYMTAB`; `LC_DYLD_INFO` with `LC_DYLD_CHAINED_FIXUPS`; `LC_DYSYMTAB` relocation tables
beside `LC_DYLD_CHAINED_FIXUPS` or `LC_DYLD_INFO_ONLY`

- **Who decides:** dyld `validStructureLinkedit`, "malformed mach-o contains LC_DYLD_CHAINED_FIXUPS and local
  relocations"
- **Tried:** ran

#### LC-13 No symbol table

No `LC_SYMTAB`, "no external symbol table"

- **Who decides:** ld64 always writes one and `strip` keeps it; a UPX stub has none, and `--symhash` has nothing to
  hash, which it reports in the same words. No loader wants it: dyld reads the table through `LC_DYSYMTAB` and the
  exports trie
- **Tried:** ran (arm64, chained fixups, ad hoc signed, `LC_SYMTAB` cut out of the table)

#### LC-14 The old and the new form of one command together

`LC_DYLD_INFO` beside `LC_DYLD_INFO_ONLY`, `LC_ROUTINES` beside `LC_ROUTINES_64`

- **Who decides:** dyld `validStructureLoadCommands` counts each pair as one command: "multiple LC_DYLD_INFO load
  commands found"

#### LC-15 No `LC_UUID`

No `LC_UUID`

- **Who decides:** dyld `validLinkedit` "missing LC_UUID" (SDK ≥ 14)
- **Tried:** dyld aborted

#### LC-16 No library linked at all

No `LC_LOAD_DYLIB` at all

- **Who decides:** dyld "must link with at least libSystem.dylib" (SDK ≥ 13)
- **Tried:** dyld aborted

#### LC-17 `LC_ID_DYLIB` where it does not belong

`LC_ID_DYLIB` in a non-dylib; `MH_DYLIB` without one

- **Who decides:** dyld `validEmbeddedPaths`
- **Tried:** dyld aborted

#### LC-18 A library or rpath name that does not end

A dylib or rpath name not NUL-terminated inside its command

- **Who decides:** dyld "string extends beyond end of load command"
- **Tried:** dyld aborted

#### LC-19 A dynamic linker other than the system one

`LC_LOAD_DYLINKER` naming anything but `/usr/lib/dyld`

- **Who decides:** kernel `load_dylinker` `DEFAULT_DYLD_PATH` → `LOAD_BADMACHO` on release kernels
- **Tried:** killed

#### LC-20 `MH_DYLDLINK` without a dynamic linker

`MH_DYLDLINK` without `LC_LOAD_DYLINKER`

- **Who decides:** kernel `needs_dynlinker && !dlp`

#### LC-21 An encrypted image

`LC_ENCRYPTION_INFO(_64)` with `cryptid` 1, FairPlay's crypter `com.apple.unfree`, or `0x10`, the null crypter
`com.apple.null`, which the line names; the 32-bit one in a 64-bit image

- **Who decides:**
  - kernel `set_code_unprotect`, which asks the FairPlay kext for the crypter by name and dies `LOAD_DECRYPTFAIL`
    without the keys, which `SC_Info/*.sinf` and `*.supp` wrap for the buying account and the device
  - dyld bitness check
- **Tried:** killed

#### LC-22 An unknown `cryptid`

`cryptid` other than 0, 1 and `0x10`

- **Who decides:** kernel `set_code_unprotect` → `LOAD_BADMACHO`, before any key is looked for

#### LC-23 An encrypted range of no bytes

`cryptsize` 0 under a nonzero `cryptid`

- **Who decides:** kernel `set_code_unprotect` logs "ignored" and loads the image as clear

#### LC-24 An encrypted range outside every segment

An encrypted range no one segment's file bytes hold, `LC_SEGMENT` and `LC_SEGMENT_64` alike

- **Who decides:** kernel `set_code_unprotect` rescans the table for a segment holding `cryptoff` to
  `cryptoff + cryptsize`, `LOAD_BADMACHO` without one; reached once the crypter has the keys, so a crafted file dies
  for the keys first

#### LC-25 `LC_DYLD_ENVIRONMENT`

`LC_DYLD_ENVIRONMENT`, and what it sets

- **Who decides:** dyld honors `DYLD_INSERT_LIBRARIES` from the image itself; a value longer than 128 bytes is cut to
  80 with its length (Apple's BlastDoor services set `DYLD_DLSYM_RESULT` to 24 KB)
- **Tried:** dyld tried to load `/tmp/evil.dylib`; signed ad hoc, "valid on disk"

#### LC-26 An executable without `MH_PIE`

An executable with no `MH_PIE`: arm64 and armv7k

- **Who decides:** kernel `pie_required` → `LOAD_FAILURE`; x86_64 runs without ASLR
- **Tried:** arm64: killed; x86_64: ran

#### LC-27 A static executable

`MH_EXECUTE` without `MH_DYLDLINK`: static

- **Who decides:**
  - kernel: x86_64 only on release kernels
  - dyld `isStaticExecutable` relaxes its own checks
- **Tried:** ran (x86_64)

#### LC-28 An unknown file type

A filetype no loader knows

- **Who decides:** dyld "unknown mach-o filetype"

### Segments and sections

Segments are what the kernel maps. Sections are what tools read, and what Rosetta translates from. No loader maps
by section, so a section can describe bytes that are not the bytes that run. The rules of the live dyld in this
group apply to images dyld manages, and some only to images built against a recent SDK.

| Rule                                                                             | What it names                                                     | Readers               |
|:---------------------------------------------------------------------------------|:------------------------------------------------------------------|:----------------------|
| [SG-01](#sg-01-a-segment-not-aligned-to-a-page-in-the-file)                      | A segment not aligned to a page in the file                       | kernel                |
| [SG-02](#sg-02-a-segment-command-that-does-not-hold-its-sections)                | A segment command that does not hold its sections                 | kernel, dyld          |
| [SG-03](#sg-03-protection-bits-that-do-not-hold)                                 | Protection bits that do not hold                                  | kernel, dyld          |
| [SG-04](#sg-04-two-segments-of-one-name-or-one-with-no-name)                     | Two segments of one name, or one with no name                     | dyld, Rosetta         |
| [SG-05](#sg-05-too-many-segments-or-commands-larger-than-__text)                 | Too many segments, or commands larger than `__TEXT`               | dyld                  |
| [SG-06](#sg-06-__data_const-without-read-and-write)                              | `__DATA_CONST` without read and write                             | dyld                  |
| [SG-07](#sg-07-a-section-outside-its-segment)                                    | A section outside its segment                                     | dyld                  |
| [SG-08](#sg-08-a-section-whose-file-offset-does-not-match-its-address)           | A section whose file offset does not match its address            | Rosetta, static tools |
| [SG-09](#sg-09-segments-that-overlap)                                            | Segments that overlap                                             | dyld                  |
| [SG-10](#sg-10-a-section-past-the-file-or-sections-that-overlap)                 | A section past the file, or sections that overlap                 | static tools          |
| [SG-11](#sg-11-a-zero-fill-section-with-a-file-offset-or-a-section-with-no-name) | A zero-fill section with a file offset, or a section with no name | dyld                  |
| [SG-12](#sg-12-sections-as-the-live-dyld-checks-them)                            | Sections as the live dyld checks them                             | dyld                  |
| [SG-13](#sg-13-a-section-align-field-too-large-not-named)                        | A section align field too large (not named)                       | dyld                  |
| [SG-14](#sg-14-__data_const-without-sg_read_only-not-named)                      | `__DATA_CONST` without `SG_READ_ONLY` (not named)                 | dyld                  |
| [SG-15](#sg-15-__text-without-sections)                                          | `__TEXT` without sections                                         | research              |
| [SG-16](#sg-16-__text-much-larger-in-memory-than-in-the-file)                    | `__TEXT` much larger in memory than in the file                   | research              |
| [SG-17](#sg-17-a-writable-and-executable-segment)                                | A writable and executable segment                                 | kernel, research      |
| [SG-18](#sg-18-a-look-alike-segment-or-section-name)                             | A look-alike segment or section name                              | static tools          |
| [SG-19](#sg-19-a-non-zero-reserved-field)                                        | A non-zero `reserved` field                                       | no reader             |
| [SG-20](#sg-20-an-apple-protected-segment)                                       | An Apple-protected segment                                        | kernel, static tools  |

#### SG-01 A segment not aligned to a page in the file

A segment's file offset not page aligned, even an empty one; the page is the platform's as `MachORep::pageSize` has
it, 4 KiB for arm64 on iOS before 16 and tvOS

- **Who decides:** kernel `load_segment` "can't mmap() it if it's not page-aligned" `LOAD_BADMACHO`
- **Tried:** killed

#### SG-02 A segment command that does not hold its sections

A segment command's size not `nsects` sections exactly

- **Who decides:**
  - dyld "does not match nsects"
  - kernel "sections would fit"

#### SG-03 Protection bits that do not hold

Protection bits beyond rwx; `initprot` outside `maxprot`

- **Who decides:**
  - dyld "invalid bits set"
  - kernel `vm_map_enter`

#### SG-04 Two segments of one name, or one with no name

Two segments of one name; an empty name

- **Who decides:** dyld (cache builder); `__LINKEDIT` twice: Rosetta "multiple __LINKEDIT segments"
- **Tried:** ran

#### SG-05 Too many segments, or commands larger than `__TEXT`

More than 255 segments; `sizeofcmds` past `__TEXT`

- **Who decides:** dyld `validSemanticsSegments` "too many segments %llu (max 255)", "load commands exceed length of
  __TEXT segment"

#### SG-06 `__DATA_CONST` without read and write

`__DATA_CONST` not rw- in an image dyld manages

- **Who decides:** live dyld `validSemanticsSingleSegment` "__DATA_CONST segment permissions is not 'rw-'", gated by
  `isDyldManaged` alone

#### SG-07 A section outside its segment

A section's address range outside its segment

- **Who decides:** dyld `validSegments` "end address is beyond containing segment"
- **Tried:** dyld aborted

#### SG-08 A section whose file offset does not match its address

A section's file offset not where its address lays it (`offset ≠ fileoff + addr − vmaddr`), or laid past 2^64 by a
segment that maps most of the address space

- **Who decides:**
  - no loader maps by section: static tools read the section's `offset`, the loader maps the segment
  - Rosetta translates from the section
- **Tried:** crashed under Rosetta, "valid on disk" when signed; would run natively

#### SG-09 Segments that overlap

Segments overlapping in the file or in memory, however many: one pass in the order of their starts, each against the
one reaching furthest before it

- **Who decides:** dyld `validSegments`; a crafted table of thousands of segments would cost their square

#### SG-10 A section past the file, or sections that overlap

A section's `offset + size` past the file, overlapping sections

- **Who decides:** static tools

#### SG-11 A zero-fill section with a file offset, or a section with no name

A zero-fill section with a file offset; a section with an empty name

- **Who decides:** live dyld `validSemanticsSingleSegment` "has a zero-fill section type, but offset field is not
  zero", "has an empty section name": images dyld manages, built against the fall-2026 SDK or later (`Policy`, epoch
  0x4F29), on the path that maps from disk

#### SG-12 Sections as the live dyld checks them

A section's address not aligned to its align field; a section with content and no file offset; two sections sharing
addresses; in a segment that is mapped (Go's `__DWARF` has no vmsize)

- **Who decides:** live dyld `Header::validSections` "align field does not match address", "has offset=0 but is not a
  zero-fill section type", "start address overlaps previous section"

#### SG-13 A section align field too large (not named)

A section's align field past 2^15

- **Who decides:**
  - live dyld "too large for VM to support"
  - not named: Tor Browser's and numpy's dylibs declare 2^16 and run; the padding exempted before a section stops at a
    page whatever the field holds, so a field of 20 hides no payload

#### SG-14 `__DATA_CONST` without `SG_READ_ONLY` (not named)

`__DATA_CONST` without `SG_READ_ONLY`

- **Who decides:**
  - live dyld "__DATA_CONST segment missing SG_READ_ONLY flag"
  - not named: 177 of Apple's own slices lack it (`libccid`, the toolchain's Swift libraries), so dyld does not refuse
    it

#### SG-15 `__TEXT` without sections

`__TEXT` without sections

- **Who decides:** research: packers, crafted stubs

#### SG-16 `__TEXT` much larger in memory than in the file

`__TEXT`'s `vmsize` more than a page past its `filesize`

- **Who decides:** research: room to unpack into (UPX)
- **Tried:** killed only because it overlapped `__DATA_CONST`

#### SG-17 A writable and executable segment

A segment both writable and executable; an executable segment not `__TEXT` (nor `__TEXT_EXEC` in a kext)

- **Who decides:**
  - kernel on arm64 `vm_map_enter` "curprot cannot be write+execute. turning off execute": the segment is mapped,
    execute off, not refused
  - research on x86_64: Keydnap's `__TEXT` is rwx; the i386 linker's `__IMPORT` is rwx by design and not named
- **Tried:** ran, unsigned x86_64

#### SG-18 A look-alike segment or section name

A segment or section name with bytes after its NUL, or not printable ASCII (`__TEXT\0junk`, a Cyrillic е in `__text`);
shown quoted

- **Who decides:** `strncmp` readers and prefix readers disagree; lookalikes
- **Tried:** ran, "valid on disk" when signed

#### SG-19 A non-zero `reserved` field

`mach_header_64.reserved` not zero

- **Who decides:** no reader
- **Tried:** ran

#### SG-20 An Apple-protected segment

A segment flagged `SG_PROTECTED_VERSION_1`: the kernel decrypts its pages as it maps them, but for the image's first
three, `APPLE_UNPROTECTED_HEADER_SIZE` counted from the image's start (`unprotect_dsmos_segment`, Apple's protection
of a few 10.4 to 10.6 binaries), so a third party's code reads encrypted on disk; the line counts what of the segment
stays clear

- **Who decides:**
  - kernel `load_segment`
  - static tools read the file

### Entry point

Execution starts where `LC_MAIN` or `LC_UNIXTHREAD` points. A disassembler starts at `__text`. An entry anywhere
else is worth a line.

| Rule                                                     | What it names                              | Readers      |
|:---------------------------------------------------------|:-------------------------------------------|:-------------|
| [EP-01](#ep-01-lc_main-pointing-outside-executable-code) | `LC_MAIN` pointing outside executable code | dyld         |
| [EP-02](#ep-02-an-entry-in-__text-that-is-not-in-code)   | An entry in `__TEXT` that is not in code   | research     |
| [EP-03](#ep-03-lc_unixthread-and-its-program-counter)    | `LC_UNIXTHREAD` and its program counter    | kernel, dyld |

#### EP-01 `LC_MAIN` pointing outside executable code

`LC_MAIN`: `__TEXT`'s address + `entryoff` in a segment that is not executable, or in none

- **Who decides:** dyld `validMain` "LC_MAIN points to non-executable segment"
- **Tried:** `SIGBUS` at the jump; "valid on disk" when signed

#### EP-02 An entry in `__TEXT` that is not in code

An entry in `__TEXT` but in no section, or in one that holds no code (`__cstring`, `__const`, a protector's own); a
stub section is an entry too, which an app extension enters through for its imported `_NSExtensionMain` (496 of the
OS's arm64e slices), as is GCC's `__text_startup`

- **Who decides:** research

#### EP-03 `LC_UNIXTHREAD` and its program counter

`LC_UNIXTHREAD`: the pc register (`rip` index 16, `eip` 10, arm `pc` 15, arm64 `pc` 32) in a non-executable segment,
or a flavor the arch does not have; every thread state in the command walked, each a flavor `thread_entrypoint` takes
(x86_64: its state and `x86_THREAD_FULL_STATE64`), the last one's pc the entry where dyld reads the first, which is
named when there are several; the first must be the flavor dyld's `entryAddrFromThreadCmd` takes, x86_64's thread
state and not its full one, or dyld finds no entry; the full state is refused by the kernel on Apple silicon for a
translated process (`load_unixthread` takes `x86_THREAD_STATE64` alone, and leaves the entry to Rosetta's runtime);
`LC_UNIXTHREAD` alone in an arm64 executable, which dyld halts ("main executable has no entry point":
`Header::mainOffset` reads `LC_MAIN` alone there, where the x86_64 slice enters by the command)

- **Who decides:**
  - dyld `entryAddrFromThreadCmd`, `mainOffset`
  - kernel `load_threadentry`, `load_unixthread`
- **Tried:** `SIGBUS`; arm64 `LC_UNIXTHREAD`: dyld halted; x86_64 full state: killed, thread state: ran

### `__LINKEDIT`

`__LINKEDIT` holds the tables dyld binds with, and the signature. Each table is named by a load command. The space
between two tables is named by nothing.

| Rule                                                           | What it names                                     | Readers  |
|:---------------------------------------------------------------|:--------------------------------------------------|:---------|
| [LE-01](#le-01-a-table-outside-__linkedit-or-two-that-overlap) | A table outside `__LINKEDIT`, or two that overlap | dyld     |
| [LE-02](#le-02-__linkedit-not-at-the-end-of-the-image)         | `__LINKEDIT` not at the end of the image          | Security |
| [LE-03](#le-03-bytes-in-__linkedit-that-no-table-references)   | Bytes in `__LINKEDIT` that no table references    | research |

#### LE-01 A table outside `__LINKEDIT`, or two that overlap

A table (`LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, exports trie, chained fixups, function starts, data in code,
split info, atom info, signature) outside `__LINKEDIT`, or two overlapping

- **Who decides:** dyld `Image::isValidLinkeditLayout` "LINKEDIT content extends beyond end of segment", "LINKEDIT
  overlap"
- **Tried:** ran: not enforced at launch for a main executable

#### LE-02 `__LINKEDIT` not at the end of the image

`__LINKEDIT` not ending the image; `LC_SYMTAB` strings not ending it in a ppc image; neither a `__LINKEDIT` nor an
`LC_SYMTAB` in the image, which nothing then ends

- **Who decides:** Security `validateStructure` "invalid structure" (strict), codesign refusing to sign or verify

#### LE-03 Bytes in `__LINKEDIT` that no table references

Bytes inside `__LINKEDIT` no table references, not zero

- **Who decides:** research: a payload signed over when signed after
- **Tried:** ran; "valid on disk" when signed

### Padding

These rules are about bytes that no section and no table covers. The linker writes zeros there. None of these
ranges is non-zero in any of the OS's 4,216 slices, so anything found there was put there. This group also names
the two edits that leave such traces: a signature taken out, and UPX.

| Rule                                              | What it names                     | Readers                    |
|:--------------------------------------------------|:----------------------------------|:---------------------------|
| [PD-01](#pd-01-bytes-that-no-section-covers)      | Bytes that no section covers      | research                   |
| [PD-02](#pd-02-bytes-between-two-segments)        | Bytes between two segments        | research                   |
| [PD-03](#pd-03-bytes-appended-after-the-image)    | Bytes appended after the image    | kernel, Security, research |
| [PD-04](#pd-04-the-trace-of-a-removed-signature)  | The trace of a removed signature  | Security, research         |
| [PD-05](#pd-05-upx)                               | UPX                               | research                   |
| [PD-06](#pd-06-a-upx-header-edited-after-packing) | A UPX header edited after packing | research                   |

#### PD-01 Bytes that no section covers

Bytes no section covers that are not zero: the header pad, a segment's padding after its last section; not a gap
shorter than the alignment of the section that follows, which an older ld64 fills with no-ops on x86_64 (862 Python
extension modules)

- **Who decides:** research: a payload, free polymorphism
- **Tried:** ran; "valid on disk" when signed

#### PD-02 Bytes between two segments

Bytes between two segments that are not zero

- **Who decides:** research
- **Tried:** ran

#### PD-03 Bytes appended after the image

Bytes appended past the image's end

- **Who decides:** research: a new hash per copy, polyglots; `--exact` undoes it. Security's strict validation refuses
  them and the kernel never reads them: a signed image keeps its cdhash, and hash mode reports the bytes without
  marking it `INVALID`
- **Tried:** ran

#### PD-04 The trace of a removed signature

A `__LINKEDIT` vmsize rounded as a signature rounds it, on an image without a signature; not named of a stripped
64-bit image that records no linker (`LC_VERSION_MIN_MACOSX`, macOS 10.13 and earlier), whose `strip` may have rounded
to 16 KiB itself (cctools 1010, Xcode 15.3), nor of an image of a 4 KiB architecture linked on 16 KiB pages
(`ld -segalign 0x4000` for x86_64), whose linker rounded it so: no command records the page, and the segments show it,
each the size its sections need on 16 KiB and one of them more than they need on 4 KiB, nor of a 64-bit image `strip`
kept symbols of (`strip -S`, `strip -x`), which it rounds to 16 KiB all the same: the four zero bytes `strip` starts
its string table with show it

- **Who decides:** research: a signature came out, which `codesign --remove-signature` leaves so
- **Tried:** ran (x86_64)

#### PD-05 UPX

UPX, as is, by a modified UPX with its marker, or signed after packing, bytes appended after signing or not; a pack
header found that does not hold, or none before the 16-byte `__LINKEDIT` only UPX writes (canUnpack's style 395 "file
corrupted"), which `unpack` refuses

- **Who decides:** research; `--unpack` undoes it
- **Tried:** ran

#### PD-06 A UPX header edited after packing

A UPX `p_info` whose size for the original is not the pack header's: UPX writes the one value in both, the pack
header's under its checksum, the `p_info`'s under nothing, which its stub never reads; its ELF unpacker refuses the
two disagreeing, its Mach-O one does not look (`p_lx_elf.cpp` against `p_mach.cpp`)

- **Who decides:** research: edited after packing; the unpack fuzz harness's dylib claimed 515 MiB over a pack header
  saying 4096, which cost 554 MB to hash before `unpack` ended the image at the last byte written
- **Tried:** as UPX's own: both die under Rosetta here (SIGTRAP), the stub reading no `p_info`

### Code signature

The signature is read by three readers that agree on little. Security loads slot 0 and the alternates, hashes the
pages up to the first that fails, and checks the sealed blobs of the directory it judges by, up to slot 11. The
kernel validates every entry of the index,
checks the entitlements' seals, and hashes pages when they are touched. AMFI reads the flags and the entitlements.
Section 2.4 has the layout.

| Rule                                                                      | What it names                                              | Readers                |
|:--------------------------------------------------------------------------|:-----------------------------------------------------------|:-----------------------|
| [CS-01](#cs-01-an-arm64-image-without-a-signature)                        | An arm64 image without a signature                         | kernel                 |
| [CS-02](#cs-02-an-executable-not-signed-as-a-main-binary)                 | An executable not signed as a main binary                  | AMFI, Security         |
| [CS-03](#cs-03-code-that-does-not-hash-to-its-slots)                      | Code that does not hash to its slots                       | kernel, Security       |
| [CS-04](#cs-04-a-code-limit-short-of-the-signature)                       | A code limit short of the signature                        | kernel, dyld, Security |
| [CS-05](#cs-05-a-signature-range-larger-than-its-superblob-not-named)     | A signature range larger than its superblob (not named)    | no reader              |
| [CS-06](#cs-06-a-signature-size-that-is-not-a-multiple-of-16-not-named)   | A signature size that is not a multiple of 16 (not named)  | Security               |
| [CS-07](#cs-07-a-special-slot-that-does-not-seal-its-blob)                | A special slot that does not seal its blob                 | kernel, Security       |
| [CS-08](#cs-08-a-blob-that-should-lie-under-a-wrapper)                    | A blob that should lie under a wrapper                     | Security               |
| [CS-09](#cs-09-a-code-limit-past-the-signature)                           | A code limit past the signature                            | Security               |
| [CS-10](#cs-10-a-blob-under-the-wrong-magic)                              | A blob under the wrong magic                               | kernel, Security       |
| [CS-11](#cs-11-two-code-directories-of-one-hash-type)                     | Two code directories of one hash type                      | kernel, Security       |
| [CS-12](#cs-12-a-page-size-the-kernel-does-not-take)                      | A page size the kernel does not take                       | kernel                 |
| [CS-13](#cs-13-a-code-directory-only-security-loads)                      | A code directory only Security loads                       | kernel, Security       |
| [CS-14](#cs-14-the-index-as-the-kernel-walks-it)                          | The index as the kernel walks it                           | kernel, Security       |
| [CS-15](#cs-15-a-best-directory-that-nothing-binds)                       | A best directory that nothing binds                        | kernel, Security       |
| [CS-16](#cs-16-two-directories-of-one-hash-type-as-the-kernel-ranks-them) | Two directories of one hash type, as the kernel ranks them | kernel                 |
| [CS-17](#cs-17-hash-agility-attributes-that-bind-other-directories)       | Hash-agility attributes that bind other directories        | Security               |
| [CS-18](#cs-18-directories-that-disagree-on-the-pages)                    | Directories that disagree on the pages                     | kernel, Security       |
| [CS-19](#cs-19-a-sha-512-code-directory)                                  | A SHA-512 code directory                                   | kernel, Security       |
| [CS-20](#cs-20-a-scattered-code-directory)                                | A scattered code directory                                 | Security               |
| [CS-21](#cs-21-ad-hoc-linker-signed-no-hardened-runtime-not-named)        | Ad hoc, linker signed, no hardened runtime (not named)     | no reader              |
| [CS-22](#cs-22-no-cms-blob-behind-a-directory-that-is-not-ad-hoc)         | No CMS blob behind a directory that is not ad hoc          | identity               |
| [CS-23](#cs-23-a-cms-blob-behind-an-ad-hoc-directory)                     | A CMS blob behind an ad-hoc directory                      | Security               |
| [CS-24](#cs-24-the-flags-and-the-team-read-from-the-best-directory)       | The flags and the team read from the best directory        | Security               |
| [CS-25](#cs-25-entitlements-that-opt-out-of-hardening)                    | Entitlements that opt out of hardening                     | identity               |
| [CS-26](#cs-26-der-entitlements-as-amfi-reads-them)                       | DER entitlements as AMFI reads them                        | kernel, AMFI, Security |

#### CS-01 An arm64 image without a signature

An arm64 image without a signature

- **Who decides:** kernel `cs_process_global_enforcement` → `LOAD_FAILURE`; a fresh unsigned build is the one thing
  the toolchain makes that gets a line
- **Tried:** killed

#### CS-02 An executable not signed as a main binary

An executable not signed as a main binary: `CS_EXECSEG_MAIN_BINARY` clear in the `execSegFlags` of the code directory
the kernel reads the signature by. A directory older than version 0x20400 has no such flag and is not named

- **Who decides:** AMFI `_cred_label_update_execve` from macOS 27.4 on (26D5036l, a beta): `csblobHasExecSegFlags`, a
  version of 0x20400 or more, and not `csblobDeclaresMainBinary`, bit 0 of the field: "is not signed as a main
  binary". Not in 27.3.1 (26C91), where AMFI only gives such a signature no entitlements ("has entitlements but is not
  a main binary", read, not tried). Security does not read the flag: codesign "valid on disk"
- **Tried:** killed (arm64, and x86_64 under Rosetta, 27.4 beta); ran with the flag cleared in the SHA-1 directory
  alone, and with the SHA-256 directory's version set to 0x20300; on macOS 27.3.1 the test that crafts these passes,
  and it expects every variant to run there

#### CS-03 Code that does not hash to its slots

A code directory whose slots do not hash the code: which page, the first, where Security stops; hash mode lists every
one

- **Who decides:**
  - Security `validateExecutable` `kSecCFErrorInvalidPage`
  - the kernel kills on that page
- **Tried:** `SIGSEGV`, or killed

#### CS-04 A code limit short of the signature

Code limit short of the signature's offset: pages before the signature left unsigned

- **Who decides:**
  - kernel `csb_end_offset`: segments past it refused, pages inside a segment past it unsigned
  - Security: `codesign -v` reports "invalid or unsupported format"
  - dyld "code signature does not cover entire file up to signature"
- **Tried:** ran (x86_64 unenforced)

#### CS-05 A signature range larger than its superblob (not named)

`LC_CODE_SIGNATURE`'s `datasize` past its superblob's length

- **Who decides:** not named: Apple's own arm64e slices keep a stale signature's hashes there, where the x86_64
  slice's larger signature sized the range (272 OS slices)

#### CS-06 A signature size that is not a multiple of 16 (not named)

`LC_CODE_SIGNATURE`'s `datasize` not a multiple of 16

- **Who decides:**
  - Security `assure_signature_space` "signature size not a multiple of 16"
  - not named: ld64's linker signatures have any size (1,169 Homebrew slices)

#### CS-07 A special slot that does not seal its blob

A special slot not hashing its blob: requirements, top directory, entitlements, slot 6, DER entitlements, the launch
and library constraints; not Info.plist, whose slot seals a bundle's plist as often as the `__info_plist` section's,
and which a signer may leave at zero (Apple's own `fairplayd`), nor the resource directory

- **Who decides:**
  - kernel `csblob_find_special_slot_blob` for entitlements and DER (`EBADEXEC`)
  - Security `validateNonResourceComponents` visits the slots the best directory has, up to `cdSlotMax`, 11, and
    `component` wants each sealed one there and hashing: codesign "invalid signature" for slots 4, 6 and 8 to 11
    sealed and missing or changed, "valid on disk" for slot 12 and for a wrong seal in an alternate, which it never
    reads
- **Tried:** killed

#### CS-08 A blob that should lie under a wrapper

A blob that should lie under a wrapper and does not: the top directory's, slot 4, or slot 6's when the best directory
has that many slots

- **Who decides:** Security `EmbeddedSignatureBlob::component`: a slot whose component is not a blob of its own
  (`cdComponentIsBlob`) is sealed over what lies under a `BlobWrapper`, `errSecCSSignatureInvalid` otherwise: codesign
  "invalid or unsupported format for signature"

#### CS-09 A code limit past the signature

Code limit past the signature's offset, in the best directory

- **Who decides:** Security `SingleDiskRep::strictValidate`, "code limit must cover (exactly) the entire file":
  codesign "invalid or unsupported format for signature"

#### CS-10 A blob under the wrong magic

A blob under another magic than its slot's: the CMS wrapper (0xfade0b01), the entitlements (0xfade7171), their DER
form (0xfade7172); what such entitlements claim is granted to nothing

- **Who decides:**
  - Security `EmbeddedSignatureBlob::blobData` throws errSecCSSignatureInvalid for the CMS
  - kernel `cs_validate_csblob` refuses the signature (EBADEXEC) for the entitlements, codesign warns "invalid
    entitlements blob"

#### CS-11 Two code directories of one hash type

Two code directories of one hash type: refused red, as hash mode refuses it

- **Who decides:**
  - kernel "multiple hash=%d CodeDirectories; rejecting"
  - Security `loadCodeDirectories` throws `errSecCSSignatureInvalid` (26B118), codesign "invalid or unsupported format
    for signature"

#### CS-12 A page size the kernel does not take

A page size other than 4 KiB or 16 KiB

- **Who decides:** kernel `cs_validate_codedirectory` "disallowing unsupported code signature page shift"

#### CS-13 A code directory only Security loads

A code directory shorter than 0x70 bytes, under another magic than 0xfade0c02, with an identifier offset of 0 or past
its end, or (version 0x20600 on, linkage hash type set) a linkage past its end: Security loads it, the kernel refuses
the signature whole

- **Who decides:**
  - kernel `cs_validate_codedirectory` (26B118): `length < 0x70 || magic != 0xfade0c02`, identOffset non-zero and
    below the length, linkage bounds
  - Security `CodeDirectory::validateBlob` checks none of them, `codesign -vvv --strict` reports "valid on disk"
- **Tried:** killed (arm64)

#### CS-14 The index as the kernel walks it

The index as the kernel walks it: a directory past a gap in the alternates, two entries of an entitlements or a
constraint slot (5, 7, 8 to 11), a constraint under another magic than 0xfade8181, an entry at offset 0

- **Who decides:**
  - kernel `cs_validate_csblob` validates every entry by type, `F_ADDFILESIGS_RETURN` refuses with EBADEXEC
  - Security `loadCodeDirectories` stops at the first alternate missing, `SuperBlob::find` takes the first entry,
    offset 0 tolerated
- **Tried:** killed (arm64)

#### CS-15 A best directory that nothing binds

A best directory the CMS neither signs nor binds: another than slot 0's ranks first, and the signer wrote no
hash-agility attribute

- **Who decides:** Security `verifySignature` verifies the CMS over slot 0's directory and checks the cdhashes plist
  and the v2 attribute only when the signer wrote them; `codeDirectory()` and the kernel's `cs_validate_csblob` take
  the best-ranked directory: codesign "valid on disk" and "satisfies its Designated Requirement" for /bin/ls with a
  SHA-384 directory added, its identifier read from the added one

#### CS-16 Two directories of one hash type, as the kernel ranks them

Two code directories of one hash type in the index: refused when the second meets the first as the best so far, taken
when a stronger one is entered before it

- **Who decides:** kernel `cs_validate_csblob` (xnu `bsd/kern/ubc_subr.c` as published, and the 26B131 kernelcache,
  the function that prints the message, its rank table 1, 3, 2, 4 by hash type): each directory ranked by `hash_rank`
  as it comes, SHA-1 1, truncated SHA-256 2, SHA-256 3, SHA-384 4, the highest kept, `rank == best_rank` "multiple
  hash=%d CodeDirectories in signature; rejecting", a lower rank passed over

#### CS-17 Hash-agility attributes that bind other directories

The signer's hash-agility attributes not binding every directory the signature holds: the cdhashes plist
(1.2.840.113635.100.9.1) other than each loaded directory's cdhash truncated to 20 bytes in hash-type order, or the v2
attribute (.9.2) other than one full cdhash per loaded directory by its digest algorithm

- **Who decides:** Security `validateDirectory` (verifySignature inlined, 26B118): errSecCSSignatureFailed on either;
  a signer that wrote neither binds nothing, codesign takes it
- **Tried:** codesign "invalid signature" (a self-signed CMS whose attributes name a directory changed since)

#### CS-18 Directories that disagree on the pages

Code directories that disagree on their code limit or page size: every directory's slots are checked over the pages
the lowest hash type's directory cuts, as Security cuts them, and the disagreement named

- **Who decides:**
  - Security `validateExecutableSlots` (inlined in `staticValidateCore`, 26B118) takes codeLimit and pageSize from the
    first directory of its map, the lowest hash type, and compares each directory's slot at the same index
  - the kernel `cs_validate_page` cuts by the directory it ranks first
- **Tried:** codesign "valid on disk" where the other directory's own pages would not hash

#### CS-19 A SHA-512 code directory

A SHA-512 code directory

- **Who decides:**
  - Security `hashPriorities` [5, 4, 2, 3, 1]: ranked first, the flags, team and CDHash read by it, as hash mode
    orders the directories
  - kernel `cs_validate_codedirectory` knows no hash type 5 and refuses the signature
  - codesign writes none (`--digest-algorithm` takes no sha512)

#### CS-20 A scattered code directory

A scattered code directory

- **Who decides:** Security `validateExecutable` reads no scatter vector and checks the slots in order: codesign
  reports "invalid signature" for slots that do not hash the pages from the start, whatever the vector

#### CS-21 Ad hoc, linker signed, no hardened runtime (not named)

Ad hoc (`CS_ADHOC`), linker signed (`CS_LINKER_SIGNED`), no hardened runtime

- **Who decides:** not named: every arm64 build has one, and Apple's own platform binaries lack the hardened-runtime
  flag

#### CS-22 No CMS blob behind a directory that is not ad hoc

A CMS blob missing behind a directory not flagged ad hoc

- **Who decides:** identity: an `ldid`-style signature

#### CS-23 A CMS blob behind an ad-hoc directory

A CMS blob behind a directory flagged ad hoc

- **Who decides:** Security `verifySignature` returns before reading it: "ad-hoc signed code is considered validly
  signed by definition"

#### CS-24 The flags and the team read from the best directory

The ad-hoc flag and the team identifier read from the best code directory, the kernel's choice, where the CMS blob is
verified over slot 0: two directories that disagree are read as Security reads them

- **Who decides:** Security `codeDirectory()` picks by `hashPriorities`, `teamID()` reads it, the detached content is
  the slot-0 blob (26B118 `validateDirectory`)

#### CS-25 Entitlements that opt out of hardening

Entitlements that opt out of hardening: `com.apple.security.cs.allow-unsigned-executable-memory`, `allow-jit`,
`allow-dyld-environment-variables`, `disable-library-validation`, `disable-executable-page-protection`,
`get-task-allow`, `cs.debugger`

- **Who decides:** identity
- **Tried:** ran, "valid on disk"

#### CS-26 DER entitlements as AMFI reads them

The DER entitlements (slot 7) decoded as AMFI reads them, the entitlement verdicts read from them, and a disagreement
with the XML form named by key; what AMFI refuses the code for named, with no verdict: a root other than the version 1
wrapper (application 16, INTEGER 1, a context-16 dictionary, nothing after it) or a version 0 SET, keys not strictly
ascending under version 1, a pair that is not a string key and one value, a value other than BOOLEAN, INTEGER,
UTF8String, SEQUENCE or a dictionary under the root's tag, nesting past 12 levels; bytes past the wrapper or the
version 0 dictionary are not read

- **Who decides:**
  - CoreEntitlements `CEValidateWithOptions` and `recursivelyValidateEntitlements` (26B118 kernelcache), run by AMFI's
    `CEContextInitWithTypeLegacy` with options admitting OCTET STRING, NumericString, UTCTime and dictionaries under
    other tags, which exec refuses all the same (arm64, macOS 27.2: killed)
  - the kernel's `cs_validate_csblob` checks the blob's magic alone
  - `codesign -d --entitlements -` runs the validator under other options and decodes a nested SET AMFI kills
- **Tried:** killed (arm64), codesign "could not validate entitlement data"

### The signer

Who signed is two questions. Does the CMS signature verify over the code directory? That is Security's
`verifySignature`. And does the certificate chain satisfy a requirement? Security builds the chain with no anchors
of its own, so a self-signed certificate verifies. Gatekeeper and AMFI then class the chain, each with its own list
(section 10.2).

| Rule                                                              | What it names                                     | Readers                      |
|:------------------------------------------------------------------|:--------------------------------------------------|:-----------------------------|
| [SN-01](#sn-01-a-signature-that-does-not-verify)                  | A signature that does not verify                  | kernel, AMFI, Security       |
| [SN-02](#sn-02-more-or-fewer-than-one-signer)                     | More or fewer than one signer                     | kernel, AMFI, Security       |
| [SN-03](#sn-03-a-cms-blob-with-content-attached)                  | A CMS blob with content attached                  | Security                     |
| [SN-04](#sn-04-a-cms-length-taken-at-its-word)                    | A CMS length taken at its word                    | Security                     |
| [SN-05](#sn-05-an-expired-chain)                                  | An expired chain                                  | Security                     |
| [SN-06](#sn-06-a-timestamp-chain-outside-the-apple-roots)         | A timestamp chain outside the Apple roots         | Security                     |
| [SN-07](#sn-07-a-timestamp-that-does-not-verify)                  | A timestamp that does not verify                  | kernel, AMFI, Security       |
| [SN-08](#sn-08-a-chain-outside-the-apple-roots)                   | A chain outside the Apple roots                   | kernel, Security, Gatekeeper |
| [SN-09](#sn-09-a-development-or-submission-certificate)           | A development or submission certificate           | AMFI, Gatekeeper             |
| [SN-10](#sn-10-an-apple-certificate-that-is-not-for-code)         | An Apple certificate that is not for code         | AMFI, Gatekeeper             |
| [SN-11](#sn-11-a-developer-id-signature-from-before-notarization) | A Developer ID signature from before notarization | Gatekeeper                   |
| [SN-12](#sn-12-a-team-identifier-the-certificate-does-not-bear)   | A team identifier the certificate does not bear   | Security                     |
| [SN-13](#sn-13-entitlements-amfi-reserves)                        | Entitlements AMFI reserves                        | AMFI                         |

#### SN-01 A signature that does not verify

The CMS signature not verifying over the code directory, or no signer in it

- **Who decides:**
  - Security `verifySignature` → `errSecCSSignatureFailed`
  - the kernel asks amfid, which refuses
- **Tried:** killed on arm64

#### SN-02 More or fewer than one signer

A CMS blob with other than one signer

- **Who decides:**
  - Security `verifySignature` since macOS 27.2 (26B118): "CMS has %zu signers, expected exactly one",
    errSecCSSignatureFailed. macOS 27.0 (26A428) asks `CMSDecoderCopySignerStatus` for signer 0 alone
  - the kernel asks amfid, which refuses
- **Tried:** codesign "invalid signature" (the same signer twice); codesign verifies it on macOS 27.0.1

#### SN-03 A CMS blob with content attached

A CMS blob that carries content of its own, where a code signature's content is detached: the decoder digests that
content as it reads it and never the code directory, so the signature verifies over bytes the signer chose. Content of
no bytes counts as none: the directory is digested

- **Who decides:** Security `verifySignature` from macOS 27.3.1 on (26C91, and 26D5036l): `CMSDecoderCopyContent` once
  the message is final, and for any content "CMS has attached content, expected detached content only",
  errSecCSSignatureFailed. 27.2 (26B123) does not ask for the content (read, not tried: 27.3.0 was not at hand
  either). The rule is `verifySignature`'s, not the decoder's: `CMSDecoderCopySignerStatus` reports such a signer
  valid on 27.4
- **Tried:** codesign "invalid signature" (27.4 beta), with the directory itself attached and with other bytes
  attached; on macOS 27.3.1 the test that crafts these passes, and it expects `codesign --verify` to refuse both there

#### SN-04 A CMS length taken at its word

A CMS blob with a length Security's decoder would take at its word, named with the element and its offset: one that
gives more than the bytes left, of the message itself or of an element that no definite length encloses. Any other
fault is left to the decoder, which refuses it or reads no elements there: codesign "valid on disk" for a byte after
the message and for an OID cut short in the root certificate's name

- **Who decides:** Security's decoder, `SEC_ASN1DecoderUpdate` (26B118): a child's length is checked against the first
  definite length around it, its parent's or one further out (`sec_asn1d_prepare_for_contents`,
  `sec_asn1d_check_and_subtract_length`, 26B123); with none around it, as under the indefinite lengths its own encoder
  writes for a signature's outer sequences, it allocates as many bytes as the length gives, anything under 2 GiB
  (`PORT_ArenaAlloc`), and fills it: 857 MB resident for a 4 KiB blob, which the signer fuzz harness found. The reader
  reads tags and lengths as the decoder does (`sec_asn1d_parse_more_identifier`, `sec_asn1d_parse_more_length`,
  `sec_asn1d_push_state`) and refuses that length first, with the words of where; measured on CMSDecoder, 716 MB for
  the length under an indefinite parent, 2 MB and a refusal for the same length under a definite one, and a refusal
  with nothing allocated for 512 MiB under an indefinite element that a definite one encloses
- **Tried:** not run: such a blob is no signature to Security either, which decodes it to the fault and stops, the
  memory spent

#### SN-05 An expired chain

A chain expired or not yet valid at the date the signer claims, the secure timestamp's, else the signing time:
tolerated, as Security tries again with expiry allowed only without a secure timestamp; refused under the directory's
CS_ENFORCE_EXPIRATION flag (`codesign -o expires`)

- **Who decides:** Security `validateDirectory`: a second evaluation with CSSM_TP_ACTION_ALLOW_EXPIRED when the first
  fails with CERT_EXPIRED or CERT_NOT_VALID_YET and mSigningTimestamp is 0, then CSSMERR_TP_CERT_EXPIRED under
  kSecCodeSignatureEnforceExpiration (0x400)
- **Tried:** codesign "valid on disk" for the tolerated one, "invalid signature" for the flagged one

#### SN-06 A timestamp chain outside the Apple roots

A secure timestamp whose chain ends outside Apple's roots behind a signer anchored at Apple

- **Who decides:** Security `validateDirectory`: isAppleCA on the signer's anchor requires isAppleCA on the
  timestamp's, else CSSMERR_TP_NOT_TRUSTED "timestamp policy verification failed"; the decoder verifies the token
  against the system's anchors before any of it, so no test reaches the rule offline (a Developer ID signature with a
  DigiCert token did, in the second review)

#### SN-07 A timestamp that does not verify

A secure timestamp that does not verify, a byte changed in its time or in the authority's signature: named as the CMS
signature not verifying. A time that is not `YYYYMMDDhhmmssZ`, the fraction of a second RFC 3161 allows included,
fails the token as well in the sources, behind the authority's signature, where no test reaches it

- **Who decides:**
  - Security's decoder verifies the token with the signer's signature (`SecCmsSignerInfoVerifyUnAuthAttrsWithPolicy` →
    `decodeTimeStampTokenWithPolicy`), so `CMSDecoderCopySignerStatus` reports an invalid signature: `verifySignature`
    → `errSecCSSignatureFailed`
  - the kernel asks amfid, which refuses
  - Security, for the time: `SecTSAValidateTimestamp` refuses a `genTime` of 16 bytes or more, and
    `convertGeneralizedTimeToCFAbsoluteTime` reads the rest as `yyyyMMddHHmmss'Z'`
- **Tried:** killed on arm64; codesign "invalid signature"

#### SN-08 A chain outside the Apple roots

A chain that ends outside Apple's roots (self-signed, another CA)

- **Who decides:**
  - Security builds the chain with `CSSM_TP_ACTION_IMPLICIT_ANCHORS` and no anchors: `codesign -v` passes, the kernel
    runs it
  - syspolicyd's `PolicyScanner` matches no requirement: `spctl` "rejected"
- **Tried:** ran (arm64, a self-signed Developer ID-shaped leaf)

#### SN-09 A development or submission certificate

A development or App Store submission leaf (`6.1.12`, `6.1.2`, `6.1.7`, `6.1.4`) under Apple's root

- **Who decides:**
  - AMFI `developerRequirement` accepts it
  - Gatekeeper has no requirement for it: "rejected"
- **Tried:** ran

#### SN-10 An Apple certificate that is not for code

An Apple-issued leaf for something other than code (installer certificates, others)

- **Who decides:** neither AMFI's `basicRequirement` nor Gatekeeper

#### SN-11 A Developer ID signature from before notarization

A Developer ID signature meeting `legacy`: account created before 2019-04-07 (extension `6.1.33`, when present),
secure timestamp before 2019-06-01; the timestamp token verified here with no network, its imprint over the signature
and its chain to the system's anchors, where trustd may fetch the authority's issuer

- **Who decides:** `legacydevid.cpp` `meetsDeveloperIDLegacyAllowedPolicy`: Gatekeeper runs it without a ticket

#### SN-12 A team identifier the certificate does not bear

The code directory's team identifier not the leaf's OU, behind a developer certificate

- **Who decides:** Security `verifySignature` → `errSecCSBadTeamIdentifier`, only when `isAppleDeveloperCert` (WWDR
  development, Developer ID, distribution leaves)

#### SN-13 Entitlements AMFI reserves

Entitlements outside AMFI's `unrestrictedEntitlements` (`com.apple.security.*`,
`com.apple.private.signing-identifier`, `com.apple.developer.hardened-process*`) and `softRestrictedEntitlements`
(`com.apple.application-identifier`, `com.apple.security.application-groups*`): all of them under an ad-hoc, absent,
failed or outside signature; only `com.apple.private.*` under a developer's certificate, where a provisioning profile
grants the rest; none under Apple's own or the App Store's, whose apps Apple provisions itself

- **Who decides:** libmis `validateWithError:`: validated against `anchor apple`, then the bundle's provisioning
  profile; refused otherwise (`-424` with no chain at all)
- **Tried:** killed

## 7. Evasion techniques, and the reader each one defeats

Section 5 sorts the disagreements by cause. This catalogue sorts them by use: what an adversary does, and which
reader or tool it gets past.

Each technique as an adversary uses it and the reader it defeats. `verify` names every one. "Signed" means the
ad-hoc signed variant is "valid on disk" to `codesign`. The tests craft each in the group the verifier names it from:
the table, segments and sections, the entry point, what the image links, the padding, the signature, the signer, the
universal file.

|   # | Technique                                                                                                                                                                                                                      | Defeats                                                                                                                           |
|----:|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:----------------------------------------------------------------------------------------------------------------------------------|
|  E1 | Append bytes after the image (new hash per copy, polyglots)                                                                                                                                                                    | hash lists; `--exact` undoes it                                                                                                   |
|  E2 | Sign again with another identity                                                                                                                                                                                               | hash lists; `--unsign` undoes it, and its residue is named                                                                        |
|  E3 | UPX, a modified UPX (marker, XOR'd blocks), signed after packing                                                                                                                                                               | hash lists, YARA; `--unpack` undoes it                                                                                            |
|  E4 | Hide an arm64 slice past the fat table                                                                                                                                                                                         | the kernel, `file`, every scanner reading `nfat_arch`; dyld loads it                                                              |
|  E5 | Two slices of one arch: a scanner hashes one, a tool extracts the other                                                                                                                                                        | scanners that take the first match                                                                                                |
|  E6 | Label a slice with another cputype in the table                                                                                                                                                                                | scanners that trust the table; `file` reports arm64e of an arm64                                                                  |
|  E7 | Payload in fat padding, "headiting": bytes written into the free space after the fat table, which the kernel skips and the digest keeps                                                                                        | scanners that hash slices                                                                                                         |
|  E8 | A fat64 (`codesign` signs it as a generic file, the kernel runs nothing)                                                                                                                                                       | signature checks                                                                                                                  |
|  E9 | `ncmds` short of the table: hide `LC_CODE_SIGNATURE` or any command from the loaders, keep it for Security                                                                                                                     | parsers that walk `ncmds` vs `sizeofcmds`                                                                                         |
| E10 | Two `LC_CODE_SIGNATURE`: the kernel validates the first, `codesign --remove-signature` strips the last                                                                                                                         | signature removers, hash-after-unsign                                                                                             |
| E11 | Section `offset` desynced from its address: disassemblers show other code than what runs                                                                                                                                       | IDA, otool, YARA on sections, symhash-like code hashes                                                                            |
| E12 | Payload in the header pad, section tails, between segments                                                                                                                                                                     | hash lists (free polymorphism), hex-scanning                                                                                      |
| E13 | Payload inside `__LINKEDIT` between tables, signed over                                                                                                                                                                        | everything that trusts a valid signature                                                                                          |
| E14 | Entry outside `__TEXT`, by `LC_MAIN` or by `LC_UNIXTHREAD`'s pc                                                                                                                                                                | disassemblers starting at `__text`                                                                                                |
| E15 | `LC_DYLD_ENVIRONMENT` inserting a library                                                                                                                                                                                      | dylib-hijack reviews                                                                                                              |
| E16 | No `MH_PIE`, executable stack, flat namespace                                                                                                                                                                                  | exploit mitigations                                                                                                               |
| E17 | Static executable, a dylinker of its own                                                                                                                                                                                       | hooking-based EDR                                                                                                                 |
| E18 | Lookalike segment and section names (`__TEXT\0junk`, Cyrillic `__tеxt`)                                                                                                                                                        | name-based rules (`findSegment`, YARA)                                                                                            |
| E19 | rwx segment, an executable segment of another name                                                                                                                                                                             | W^X reviews                                                                                                                       |
| E20 | Code limit short: a valid signature over part of the code                                                                                                                                                                      | "valid signature" as a trust signal                                                                                               |
| E21 | Entitlements edited after signing                                                                                                                                                                                              | entitlement review without hash check                                                                                             |
| E22 | Weakening entitlements, ad hoc, linker signed                                                                                                                                                                                  | notarization-shaped trust                                                                                                         |
| E23 | Code modified after signing                                                                                                                                                                                                    | hash mode marks the cdhash `INVALID`, lists every page that fails and prints the `REHASHED` cdhash; `verify` names the first page |
| E24 | Encrypted segments (`cryptid`), Apple-protected segments                                                                                                                                                                       | static analysis                                                                                                                   |
| E25 | Strip `LC_UUID`, randomize it, randomize `reserved`, `LC_SOURCE_VERSION`, `cpusubtype` capability bits                                                                                                                         | hash lists, UUID pivots                                                                                                           |
| E26 | `LC_SEGMENT` (32-bit) in a 64-bit image: tools that parse both see a segment the kernel refuses                                                                                                                                | parsers that take both                                                                                                            |
| E27 | A self-signed certificate shaped like Developer ID: `codesign -v` passes, the kernel runs it, only Gatekeeper refuses, and only when quarantined                                                                               | "valid signature" and "Developer ID Application:" as trust signals                                                                |
| E28 | A development certificate from a real account: Apple-anchored, AMFI accepts it, Gatekeeper refuses it                                                                                                                          | reviews that check `anchor apple generic` alone                                                                                   |
| E29 | A Developer ID signature with an old secure timestamp: Gatekeeper's `legacy` path needs no ticket, and a revoked certificate is the only recourse                                                                              | notarization as a gate                                                                                                            |
| E30 | Restricted entitlements under an ad-hoc signature (`com.apple.private.*`, `aps-environment`): AMFI kills it, which a review of the plist alone does not show                                                                   | entitlement review                                                                                                                |
| E31 | A signature made over something else: a CMS blob with its content attached, put behind any code directory. The decoder verifies it over its own content, and a signer that wrote no hash-agility attributes binds no directory | "valid signature" and the signer's name as trust signals, where Security does not ask for the content (macOS 27.2)                |

Out of this tool's reach, listed so nobody looks for them here: code in extended attributes (RustyAttr, 2024) and
resource forks; bundles (Info.plist, resources, `_CodeSignature/CodeResources`, `embedded.provisionprofile`);
revocation (syspolicyd checks it online, `kSecCSEnforceRevocationChecks`), notarization tickets (online or stapled
to the bundle, never in a Mach-O) and the quarantine attribute that decides whether Gatekeeper looks at all; dylib
hijacking by search path (`@rpath`, weak dylibs, writable directories); strings and symbols resolved at runtime
(`dlsym`, custom base64, Go/Rust obfuscation); PyInstaller archives inside an arm64 slice (Jamf, 2025); packers
other than UPX (none in the wild for Mach-O that this work could find).

## 8. How `verify` is built

### One type, one pass per group

Every rule of section 6 lives in one type, `MachOVerifier` (`Sources/fashion/MachO/Verifier.swift`). It sits beside
`MachO.swift`, `Universal.swift`, `Editor.swift` and `Signer.swift`, the Mach-O layer. It is a verifier over one
image, as `MachOEditor` is an editor over one.

It parses the segments and their sections once. Then it runs the groups that dyld's own validators suggest: the
table, the segments, their sections, the entry point, what the image links, the extent, `__LINKEDIT`, the padding,
the signature. The universal file's rules, and a slice's against its table entry, are its too.

The `verify` subcommand (`Commands/Verify.swift`) only walks the files and prints the lines. What Security refuses
of a superblob comes back beside the lines and prints red after them, counted, as hash mode reports it.

### What it reads

Headers only, but for three reads:

- the bytes no section or table covers (the padding alone);
- the signature's pages (the signed extent once, as hash mode reads it);
- the superblob's blobs against their special slots.

A read that fails is the file's failure, refused and counted: bytes that cannot be read are not taken for zeros.

The signer is a fourth read. `Signer` verifies the CMS blob as `SecStaticCode::verifySignature` does, through
Security's `CMSDecoder` and trustd, with no network, no anchors of its own and self-signed certificates as implicit
ones. It then classes the chain as syspolicyd's `PolicyScanner` and libmis's `AMFIPathValidator` do:

- `anchor apple` (the Software Signing marker under the Apple Code Signing CA);
- the App Store leaves;
- Developer ID under its CA;
- the development and submission leaves;
- anything else Apple issued;
- chains that end outside Apple's three roots.

### The same verdict in hash mode

Hash mode's INVALID label is Security's static verdict as well:

- the code slots;
- the sealed blobs;
- the code limit under strict validation;
- the CMS signature verified over the primary directory and bound to every directory. The chain is left to
  `verify`.

One strict rule is left out of the label: bytes appended past the image. The kernel never reads them. They are
reported on standard error and the cdhash stays as it is.

Where Security stops at the first page that fails, hash mode checks them all and lists each with the sections it
holds. Beside an INVALID cdhash it prints the REHASHED one: the same directory with its code slots and sealed blobs
hashed again from the file. That is the cdhash `codesign` gives when the file is signed again the same way.

`hash --verify` and `thinr --verify` run the same verifier on each file they work on. They leave its findings in
the unified log alone, under the `verify` category. So a scan for another purpose records what is odd without
printing it.

### What the model carries

The model carries what the rules need.

- `Universal` reads a 32-bit fat table one entry past its count, as Security's `Universal` does. It counts that
  entry when it names arm64 (`Architecture.hidden`), a count of none included. So hash mode, `thin` and `--exact`
  see the hidden slice too. It drops an entry that does not lie in the file, which verify alone refuses.
- `MachO` keeps `ncmds`, `flags` and the 64-bit header's `reserved`, and `fileRanges(of:)` names each range a
  command references.
- `EmbeddedCodeDirectory` reads its team identifier, and whether it flags a main binary.

### Adding a rule

Adding a rule is a guard and a sentence in the group it belongs to, and a test that crafts the condition. Its doc
comment names the loader function it comes from, or the two readers it tells apart. Before it stays, it runs over
the OS trees and `/Applications` (section 9). A line true of the toolchain rather than of the file is noise, and
the rules below were dropped or narrowed for that.

### Dropped

| The rule                                                                           | Why it was dropped                                                                                                                      |
|:-----------------------------------------------------------------------------------|:----------------------------------------------------------------------------------------------------------------------------------------|
| Non-zero bytes after the superblob inside `LC_CODE_SIGNATURE`'s range              | 272 of the OS's own arm64e slices keep a stale signature's hashes there                                                                 |
| Two `LC_BUILD_VERSION`, or a version-min command beside one, outside an executable | zippered dylibs carry two, and the kernel's one-version rule is for the executable it loads                                             |
| Non-zero bytes in a gap shorter than the alignment of the section that follows     | an older ld64 fills code alignment with no-ops on x86_64: 862 Python extension modules                                                  |
| A signature size not a multiple of 16                                              | ld64's linker signatures                                                                                                                |
| A section align field past 2^15                                                    | Tor Browser, numpy                                                                                                                      |
| `__DATA_CONST` without `SG_READ_ONLY`                                              | 177 Apple slices                                                                                                                        |
| An entitlement line under the App Store leaf                                       | 60 slices of Keynote, Final Cut Pro, Apple Configurator and TestFlight carry `com.apple.private.*` entitlements Apple provisions itself |

### Prints nothing, on purpose

- A GPU image (`MH_GPU_EXECUTE`, `MH_GPU_DYLIB`, the slices of a Metal library), a dSYM, an object file, a core and
  a dylib stub (`MH_DYLIB_STUB`, the simulator SDKs' `libLLVMContainer.dylib` lays its sections at address 0), since
  no loader maps them.
- A universal file's slice of a CPU no loader knows: it is not called "neither Mach-O nor an archive".
- An ad-hoc or linker-signed signature, the hardened runtime's absence.
- An Info.plist slot left at zero.

### Named although the toolchain makes it

- An arm64 image without a signature. The kernel runs none, and a fresh unsigned build is the one thing the
  toolchain makes that gets a line.
- A flat namespace. postfix's binaries are built so, and it is the technique.

## 9. Calibration: what the rules find

A rule that fires on the toolchain's own output is noise. The three populations of section 3 were swept in October
2026, each after the rules settled. The two rules added in December 2026 were swept on one Mac only (section 11).

### 9.1 The OS

4,216 slices, 44 seconds with every CPU: 363 lines, all true of the files and none crafted.

| Slices | What was named                                                                                                                                      |
|-------:|:----------------------------------------------------------------------------------------------------------------------------------------------------|
|    246 | the postfix binaries' flat namespace                                                                                                                |
|     71 | `disable-library-validation`, an entitlement that opts out of hardening, where Apple grants it                                                      |
|     14 | `allow-unsigned-executable-memory`, likewise                                                                                                        |
|      6 | `allow-jit`, likewise                                                                                                                               |
|      5 | `get-task-allow`, likewise                                                                                                                          |
|      2 | `cs.debugger`, likewise                                                                                                                             |
|     36 | Apple's own `LC_DYLD_ENVIRONMENT`: the BlastDoor services' `DYLD_DLSYM_RESULT`, Safari's staged framework paths in `accountsd` and RemoteManagement |
|        | Rosetta's runtime, a static executable, and OpenScripting's `AppletStub`, shipped with a signature removed                                          |

The signer rules add nothing: every slice is Apple's. The header pad, section gaps, segment tails and inter-segment
gaps are zero in every slice. One bug the sweep found: a code directory with no special slots trapped `specialSlot`.

### 9.2 Third-party software

27,967 slices of `/Applications`, Homebrew and `/usr/local`.

The padding rules found four real things, and the no-op padding case the rule now skips:

- a PACE-protected dylib with 82 bytes in its header pad;
- Hopper's `__TP_CONST` tail;
- SkyTonight's `__TEXT` tail;
- an updater's `__LINKEDIT`.

The signer rules add 24 lines:

- one app signed with an Apple Development certificate (VirusTotal.app and its Sparkle, 4 slices) and one
  fuzz-corpus sample under iPhone Distribution;
- one app signed outside Apple's chains ("Hosting AU", by "Juno @Ju-X", x86_64 and i386);
- five Ableton Live libraries whose Developer ID signatures are timestamped 2019-03-26, which Gatekeeper's `legacy`
  rule runs without a ticket;
- ten ad-hoc slices of jtool2 and Geekbench entitled to `platform-application` and `com.apple.private.*`.

### 9.3 The fuzzer

Two harnesses of its own (`Fuzz/README.md`):

- `verify` runs the command's walk over the input as a file: every rule, the universal file's and the signer's;
- `signer` takes a superblob alone, so that the fuzzer's rewrites land in the CMS blob and its certificates, which
  the CMS signature does not cover, and trustd and `SecCertificateCopyValues` read them as they come.

Their seeds are the Mach-O fixtures of every test, the files the verifier tests craft, and the superblobs cut out
of them.

An earlier run of the rules inside the Mach-O harness found one trap in an older line, `Int32(self.filetype)` on a
filetype past `Int32`, fixed and covered by a test. 2.9 million runs over both `--exact` endings found nothing
after it.

### 9.4 The malware corpus

3,080,217 files: 145,207 files with a line, 242,536 lines, 606 red refusals. By kind, the largest first:

|        Lines | What was named                                                                | Where it comes from                                                    |
|-------------:|:------------------------------------------------------------------------------|:-----------------------------------------------------------------------|
|      138,000 | signatures whose code no longer hashes to a page                              | nearly all OSX.DUBROBBER's copies, see below                           |
|       28,775 | `get-task-allow`                                                              | iOS development builds                                                 |
|       24,456 | bytes appended                                                                |                                                                        |
|       11,521 | undated images                                                                |                                                                        |
|       10,923 | no `MH_PIE`                                                                   |                                                                        |
|       10,815 | non-zero fat padding                                                          | DUBROBBER's watermark and 42 old ppc fats, one with a timestamp string |
|        4,534 | bytes past the last slice                                                     |                                                                        |
|        2,239 | no `LC_UUID`                                                                  |                                                                        |
|        1,399 | bytes no section covers in `__TEXT`                                           |                                                                        |
|          761 | a flat namespace                                                              |                                                                        |
|          714 | a signature's residue                                                         |                                                                        |
|          666 | bytes no table references in `__LINKEDIT`                                     |                                                                        |
|     583, 514 | executables that link no dylib, or name no dylinker                           | UPX stubs                                                              |
|          550 | unsigned arm64 images                                                         |                                                                        |
|          481 | names with newlines in them, quoted on one line                               | sections of a BirdBox payload                                          |
| 425, 121, 69 | UPX: as is, signed after packing, by a modified UPX                           |                                                                        |
|     358, 284 | `__TEXT` rwx, and `__XHDR` overlapping it                                     | UPX 3.91                                                               |
|          137 | `ldid`-style signatures: a code directory with no CMS blob nor an ad-hoc flag | iOS.AppBuyer and others                                                |
|          129 | fat slices that are neither Mach-O nor an archive under a known CPU type      | Advanced Mac Cleaner's `infs` resources                                |
|          126 | code directories covering past the image or the signature                     | DevilRobber and HONKBOX samples cut short                              |

The corpus fixed four readings before its tally meant anything. Each was found by looking at the files behind a
count that was too round. A fifth came later.

1. A ppc image's `lc_str` offsets must be byte-swapped: 14,827 names "not terminated" and 2,734 "linked no dylib"
   before that.
2. An object file's one segment has no name and holds every section: `verify` prints nothing for an `MH_OBJECT`
   now.
3. The i386 linker's `__IMPORT` segment is rwx by design: 2,661 lines.
4. A name with a newline in it broke its line in two: names are shown quoted when not printable ASCII.
5. The kernel maps an arm64 image on 4 KiB pages where its platform calls for them, iOS before 16 and tvOS. So the
   segment alignment rule takes the platform's page rather than the linker's: 201 lines on iOS 7-era samples.

What the run found, checked by hand:

- OSX.DUBROBBER: thousands of copies of a few signed agents (`yandexd`, `speedd`, `canaryd`, `Pods`), each with
  bytes appended, each failing its signature on the same page (`codesign` agrees: "code or signature have been
  modified"), and in one family ten bytes of `\` scattered through the zero padding before the first slice of the
  universal file, at offsets that differ per copy: a watermark in the fat padding, which Security's strict
  validation would refuse and nothing else looks at.
- An AV-Comparatives sample, a ppc and i386 universal file, with the string `1488904094.25`, a timestamp, in the
  padding between the fat table and its first slice; a Crisis sample dumped from memory, `_unpacked_2ndstub`, whose
  `__OBJC` data runs past its section table and whose segment has no name.
- 550 arm64 images without a signature, which the kernel does not run; 28,775 slices entitled to `get-task-allow`,
  iOS development builds.
- 1,399 slices with bytes no section covers in `__TEXT`, 666 with bytes no table references in `__LINKEDIT`, 284
  UPX 3.91 images whose `__XHDR` is rwx and holds unreferenced bytes.
- OSX.IronCore's unpacked images (589 slices) failing their first pages, OSX.HONKBOX's (24) failing page 0.
- 10,923 executables without `MH_PIE`, 761 with a flat namespace, 2,239 without `LC_UUID`: the age of the collection.

## 10. The readers up close

### 10.1 The live loaders

The sources cited in this document are the published ones. The loaders that run are newer. So the 26B118 shared
cache and kernelcache were read in IDA, strings first.

| Reader   | What was read in its binary                                                                                                                                                                                                                                                                                                                                                                              |
|:---------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| dyld     | a `Header` validator with rules the `common/` sources lack (section 6, "live dyld"), and "code signature does not cover entire file up to signature", dyld's own name for the code-limit rule                                                                                                                                                                                                            |
| Security | `assure_signature_space` wants a signature size in multiples of 16                                                                                                                                                                                                                                                                                                                                       |
| Kernel   | its strings are the sources' (`multiple hash=%d CodeDirectories in signature; rejecting`, `disallowing unsupported code signature page shift`, `multiple entitlements blobs`, `embedded signature doesn't match attached signature`), plus the W^X rule of `vm_map_enter`: "curprot cannot be write+execute. turning off execute", which maps a writable and executable segment without execute on arm64 |

Those that held against the OS and third-party sweeps became rules, with tests. Three did not (section 8).

### 10.2 Gatekeeper and AMFI

**Gatekeeper.** syspolicyd (26B118) decides in `-[PolicyScanner policyMatchForCode:…]`. It tries five requirements
in order. Each is a `SecStaticCodeCheckValidity` with flags `0x10047` (all architectures, no executable or resource
validation, network allowed) against a requirement built in `-[PolicyScanner init]`:

1. `anchor apple`;
2. the Mac App Store: `certificate leaf[field.1.2.840.113635.100.6.1.9]`, `.9.1` on internal builds;
3. notarized: a ticket looked up by cdhash, with the opaque-signature path for unsigned code (below);
4. TestFlight: `6.1.25.1` under WWDR;
5. Developer ID:
   `certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`,
   notarized or `legacy`.

Nothing else matches: not a development certificate, not a self-signed chain `codesign -v` passes.

The opaque-signature path is for unsigned code. `checkOpaqueSignatureForCode:` signs the code ad hoc in memory
(`ADHOC`, SHA-256) and looks that cdhash up: "Checking legacy notarization". It runs only when the validity check
returns `errSecCSUnsigned`. So a signature that does not hold gets no such cdhash, and hash mode keeps `ADHOC` for
unsigned code.

Whether Gatekeeper evaluates at all is `determineGKEvaluationTypeForArguments:`: the quarantine attribute, a user
override, a script, a bundle, a notarized disk image as backing store, a library load.

**AMFI in userland.** AMFI's preflight (`+[AMFI preflightBinary:withPlatform:error:]` →
`dlsym("AMFIExecutionPreflight")` in libmis) builds an `AMFIPathValidator_macos` and calls `validateWithError:`.

| What the validator finds                                                                                                                                                                                    | Its answer                                                                                                                                                                                                                                                                                                         |
|:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| no signing identifier                                                                                                                                                                                       | `-421`: unsigned, allowed only with SIP's `CSR_ALLOW_APPLE_INTERNAL` or `CSR_ALLOW_UNRESTRICTED_FS` off                                                                                                                                                                                                            |
| `SecStaticCodeCheckValidity` failing                                                                                                                                                                        | `-420`                                                                                                                                                                                                                                                                                                             |
| an entitlement of `unrestrictedEntitlements`: exact `com.apple.private.signing-identifier`, `com.apple.developer.hardened-process`; prefixes `com.apple.security.`, `com.apple.developer.hardened-process.` | allowed                                                                                                                                                                                                                                                                                                            |
| an entitlement of `softRestrictedEntitlements`: `com.apple.application-identifier`, prefix `com.apple.security.application-groups`                                                                          | allowed                                                                                                                                                                                                                                                                                                            |
| any other entitlement                                                                                                                                                                                       | validated against the `restrictedRequirement` (`anchor apple`), then the QA App Store requirement on internal builds, then the bundle's provisioning profile (`validateUsingMacOSProvisioningProfileWithRestrictedEntitlements:…`), and refused otherwise: `-424` when the signature carries no certificate at all |

The entitlements are split between the two lists by `matchIn`. `AMFIRequirementsManager` holds the requirements:

- `developerRequirement` is the four development and submission leaves (`6.1.12`, `6.1.2`, `6.1.7`, `6.1.4`) under
  `anchor apple generic`;
- `basicRequirement` adds `anchor apple`, the App Store leaf, Developer ID under its CA, and the QA App Store leaf;
- `legacyDebuggerRequirement` is `anchor trusted and info[SecTaskAccess] = allowed`.

Where this document writes "libmis" for that validator, its code is in AppleMobileFileIntegrity.framework. In the
26B123 and 26D5036l shared caches, `-[AMFIPathValidator_macos validateWithError:]` and
`-[AMFIRequirementsManager init]` are functions of that framework.

**Security's side**, from its sources:

- `verifySignature` decodes the CMS blob with the code directory as detached content, verifies the signature, and
  builds the chain with no anchors and `CSSM_TP_ACTION_IMPLICIT_ANCHORS`. Expiry is tolerated when no secure
  timestamp dates the signature;
- the team identifier is checked against the leaf's OU only behind the certificates Apple issues to developers
  (`isAppleDeveloperCert`);
- `anchor apple` is the Software Signing marker (`1.2.840.113635.100.6.22`) on a leaf under the "Apple Code Signing
  Certification Authority" intermediate, or a cdhash in the trust cache;
- `anchor apple generic` is one of three roots: Apple Root CA, G2 and G3.

**Tried on an arm64 Mac.**

- A program signed with a self-signed certificate carrying Developer ID's markers runs (exit 42). `codesign -vv`
  reports "valid on disk" and "satisfies its Designated Requirement". `spctl -a -t exec` reports "rejected".
  `verify` prints "signed outside Apple's chains by Developer ID Application: Fashion Test (FASHIONTM), which
  Gatekeeper refuses".
- An ad-hoc signed arm64 program entitled to `com.apple.private.fashion` is killed at exec (exit 137).
- One entitled only to the soft-restricted `com.apple.application-identifier` and
  `com.apple.security.application-groups` runs: the two lists hold.

### 10.3 AMFI's exec hook, kill by kill

`_cred_label_update_execve` is AMFI's last word before a process starts. The kernel calls it once the image and its
signature are loaded. In the 26D5036l kext it refuses, in this order:

|   | What it refuses                                                                                                                                        | Its message, after "AMFI: hook..execve() killing …"                                                                                                                        | Evidence      |
|--:|:-------------------------------------------------------------------------------------------------------------------------------------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------|:--------------|
| 1 | a file with no signature, when the policy blocks unsigned code. A process translated by Rosetta is exempt from the default policy                      | "Attempt to execute completely unsigned code (must be at least ad-hoc signed)."                                                                                            | binary        |
| 2 | a signature of signer type 5                                                                                                                           | "Attempt to execute a Legacy VPN Plugin."                                                                                                                                  | binary        |
| 3 | a code directory of version 0x20400 or later that does not flag a main binary. New in the 27.4 beta                                                    | "'%s' is not signed as a main binary."                                                                                                                                     | binary, tried |
| 4 | a dyld that is not a platform binary (`CS_DYLD_PLATFORM`), when library validation is required system-wide or by the code's own `CS_REQUIRE_LV` flag   | "dyld signature cannot be verified. You either have a corrupt system image or are trying to run an unsigned application outside of a supported development configuration." | binary        |
| 5 | a signature whose entitlements cannot be loaded                                                                                                        | the reason the loader gives                                                                                                                                                | binary        |
| 6 | in a chroot, with SIP on: hardened-runtime code without `com.apple.security.cs.allow-in-chroot`, or any entitlement outside the `allowedInChroot` list | "not allowed in chroot"                                                                                                                                                    | binary        |

Two remarks.

- Row 1 is not what stops an unsigned arm64 program. The kernel's own loader refuses it first
  (`cs_process_global_enforcement`, section 6, [CS-01](#cs-01-an-arm64-image-without-a-signature)).
- Row 3 uses two helpers, `csblobHasExecSegFlags` and `csblobDeclaresMainBinary`. The 27.3.1 kext made the same
  test inline, where it loads the entitlements of a signature. There, a signature with entitlements and without the
  flag is logged as "has entitlements but is not a main binary", and it gets no entitlements: they are replaced by an
  empty set built from its identifier (binary, not tried). The 27.4 beta adds the kill at exec, entitlements or not.

The kext also carries a second policy. `_vnode_check_signature` logs "Using iOS Platform policy" when the platform
it is called with is 2, and takes another path (binary). That path was not studied.

## 11. The boundaries move

A rule is true of a build. The readers change with every release, and a change is rarely announced: it is a new
branch in a function. A static tool that froze its model of the loaders is wrong a little more with each update.

### 11.1 A timeline of the rules that moved

| When                       | Reader           | What moved                                                                                                                                          | Rule                                                              |
|:---------------------------|:-----------------|:----------------------------------------------------------------------------------------------------------------------------------------------------|:------------------------------------------------------------------|
| macOS 12                   | `codesign`, AMFI | `codesign` writes the entitlements in DER beside the XML form, as a comment in `Verifier.swift` dates it, and AMFI reads the DER form               | [CS-26](#cs-26-der-entitlements-as-amfi-reads-them)               |
| iOS 16                     | kernel           | the page of an arm64 image is 4 KiB for iOS before 16 and for tvOS, and 16 KiB otherwise                                                            | [SG-01](#sg-01-a-segment-not-aligned-to-a-page-in-the-file)       |
| 2019-04-07, 2019-06-01     | Gatekeeper       | a Developer ID account created from the first date, or a signature timestamped from the second, needs a notarization ticket. Older ones run without | [SN-11](#sn-11-a-developer-id-signature-from-before-notarization) |
| macOS 27.0 (26A428)        | Security         | `verifySignature` asks about the first signer of a CMS blob alone                                                                                   | [SN-02](#sn-02-more-or-fewer-than-one-signer)                     |
| macOS 27.2 (26B118)        | Security         | a CMS blob must have exactly one signer                                                                                                             | [SN-02](#sn-02-more-or-fewer-than-one-signer)                     |
| macOS 27.3.1 (26C91)       | Security         | a CMS blob must hold no content of its own                                                                                                          | [SN-03](#sn-03-a-cms-blob-with-content-attached)                  |
| macOS 27.3.1 (26C91)       | Security         | the first load command must fit the table                                                                                                           | the parser refused it already                                     |
| macOS 27.4 beta (26D5036l) | AMFI             | an executable must be signed as a main binary                                                                                                       | [CS-02](#cs-02-an-executable-not-signed-as-a-main-binary)         |
| macOS 27.4 beta (26D5036l) | dyld             | a `sizeofcmds` of 0x7fffffff or more is no Mach-O                                                                                                   | [LC-10](#lc-10-more-than-64-mib-of-load-commands)                 |
| warned of                  | AMFI             | the 26D5036l kext holds this warning: "%s doesn't have DER entitlements and will not work in a future release"                                      | [CS-26](#cs-26-der-entitlements-as-amfi-reads-them)               |

dyld adds a second clock for some of its rules: the SDK an image was built against. Such a rule applies only to
images built against the SDK that introduced it, so that old programs keep running. An image that links no library is refused from SDK 13 on
([LC-16](#lc-16-no-library-linked-at-all)), one without `LC_UUID` from SDK 14 on ([LC-15](#lc-15-no-lc_uuid)), and a zero-fill section with a file offset from the fall-2026
SDK on ([SG-11](#sg-11-a-zero-fill-section-with-a-file-offset-or-a-section-with-no-name)).

Two consequences for anyone who models these readers.

- **Pin each rule to a build.** A rule read in a binary names its build here, and a rule read in a source names
  the release of that source (section 14). The tests gate what they expect of `codesign` and of a launch on the
  macOS version (`#available`), so a rule that Apple withdraws fails a test.
- **Read the binaries again after each release.** The published sources trail the binaries. The changes of 27.3.1
  and of the 27.4 beta were found by comparing builds, not by reading release notes.

### 11.2 Three builds read side by side

In December 2026 the readers were read again in two later builds, macOS 27.3.1 (26C91) and the 27.4 beta (26D5036l),
against 27.2 (26B123).

The method: each image is cut out of the three builds' kernelcaches and shared caches, and the three copies are
compared function by function. A function's instructions are first written so that a moved address, register or
stack slot is no difference: a branch becomes an offset, a call the callee's name, a string reference the string.
A function that still differs is read, in IDA where the instructions do not settle it. The images compared: the
kernel and the AMFI, CoreTrust and AppleSystemPolicy kexts; dyld, Security, libmis, AppleMobileFileIntegrity,
MessageSecurity and libCoreEntitlements from the shared cache; syspolicyd and amfid from disk (27.2 and the 27.4 beta
only).

What changed for a rule:

| Build     | Reader                                                | Change                                                                                                  | Rule                                |
|:----------|:------------------------------------------------------|:--------------------------------------------------------------------------------------------------------|:------------------------------------|
| 27.3.1    | Security `SecStaticCode::validateDirectory`           | a CMS blob with content attached is refused: "CMS has attached content, expected detached content only" | new, "The signer"                   |
| 27.3.1    | Security `MachOBase::initCommands`, a new function    | the first load command must fit the table, `ENOEXEC` otherwise                                          | none: the parser refused it already |
| 27.4 beta | AMFI kext `_cred_label_update_execve`                 | an executable not signed as a main binary is killed at exec                                             | new, "Code signature"               |
| 27.4 beta | dyld `UnsafeHeader::isMachO`, `isValidMachOStructure` | a `sizeofcmds` of 0x7fffffff or more is no Mach-O                                                       | none: this tool's limit is 64 MiB   |

What did not change from 27.2 to the 27.4 beta:

- the kernel: `parse_machfile`, `load_segment`, `load_code_signature`, `load_dylinker`, `set_code_unprotect`, the
  fat handlers, `cs_validate_csblob`, `cs_validate_codedirectory`, and the write and execute rule of `vm_map_enter`.
  Their instructions are the same, or differ by a line number or a structure offset;
- dyld: the header, segment and section validators;
- Security: `Universal::Universal`, `validateStructure`, `validateExecutable`, `loadCodeDirectories`, the ASN.1
  decoder and the timestamp code;
- AMFI's `-[AMFIPathValidator_macos validateWithError:]`, libCoreEntitlements and the AppleSystemPolicy kext, which
  are identical; syspolicyd's requirement strings.

Changed and not read to the end, as none is a rule here: CoreTrust's X.509 chain check and its parsing of a CMS
certificate set (27.4 beta, in the kext and in the copies libmis and Security carry); new caps in Security's X.509
field parsing (27.4 beta, "too many general names" and its like); AMFI's launch constraints (27.3.1); syspolicyd's
cache and first-launch prompts; amfid's reporting.

Not compared: Rosetta's runtime, whose 27.2 copy lies in the IPSW's encrypted system image, and macOS 27.3.0.

Tried on an arm64 Mac running the 27.4 beta: a program signed ad hoc, its `CS_EXECSEG_MAIN_BINARY` cleared, is
killed at exec (exit 137), natively and as x86_64 under Rosetta, and `codesign -vvv --strict` reports "valid on
disk" and "satisfies its Designated Requirement". The same program runs with the directory's version set to 0x20300, and a universal file runs the slice that
kept its flag. For a CMS blob signed with its content attached, `CMSDecoderCopySignerStatus` reports a valid signer
whatever detached content the decoder is handed, and `codesign` reports "invalid signature" for a program signed so.

The test suite was then run on macOS 27.3.1, and it passes there. On that system the tests expect the program
without the flag to run, and `codesign --verify` to refuse the signatures with content attached. So both sides of
the 27.3.1 and 27.4 boundary were tried, not only read.

Calibrated on that Mac alone, not on the malware corpus. The OS trees of section 3 give the 385 lines they gave
before the two rules, and `/Applications`, Homebrew and `/usr/local` their 1,827: no line of either rule. A count
of the flag by itself:

| Population                                                                                                                                                                                     | Signed slices | Flagged a main binary | Directory before 0x20400 | Not flagged |
|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------:|----------------------:|-------------------------:|------------:|
| Executables of the OS (`/usr/bin`, `/bin`, `/sbin`, `/usr/sbin`, `/usr/libexec`, `/System/Applications`, and those under `/System/Library/CoreServices`, `Frameworks` and `PrivateFrameworks`) |         7,687 |                 7,687 |                        0 |           0 |
| Executables of `/Applications`, Homebrew, `/usr/local`, `/Library/Developer` and `/Library/Application Support`                                                                                |         5,170 |                 5,157 |                       13 |           0 |
| Dylibs and bundles of Homebrew, `/usr/lib/swift` and `/usr/libexec`, counted by file, the first directory of each                                                                              |         1,140 |                     0 |                          |             |

codesign sets the flag for an `MH_EXECUTE` and for nothing else, so an executable without it was signed by another
tool, or edited after.

## 12. Beyond naming: a canonical digest

Layer 5 follows from layer 3. Everything an adversary can change without changing what loads is the space a digest
should ignore: `--exact` already cuts appended bytes, `--unsign` the signature, `--unpack` the packer. The rest,
unreferenced bytes, `LC_UUID`, `reserved`, `LC_SOURCE_VERSION`, the order of load commands, fat padding, is small and
mechanical: a `--canonical` edit that zeroes those would give one digest to every copy that loads the same. Not
started; it adds a flag, so it is a proposal, not a change.

## 13. What this document does not cover

Section 7 ends with what is out of `verify`'s reach by design: extended attributes, bundles, revocation,
notarization tickets, search-path hijacking, runtime tricks. The limits below are of the study itself.

- **One kind of machine.** Every launch was on an Apple silicon Mac. The x86_64 results are those of a slice run
  under Rosetta there. No Intel Mac was used.
- **macOS only.** Nothing was tried on iOS, iPadOS, tvOS, watchOS or visionOS. What this document states about
  them comes from the shared sources and from code paths seen in the Mac's own binaries.
- **Rosetta by its strings.** Its runtime has no published source. Its rules were read from its messages and tried
  by launching. Its 27.2 copy was not compared with later ones: it lies in the IPSW's encrypted system image.
- **The code signing monitor.** The 26D5036l kernel can register and verify a signature with a code signing
  monitor ("unable to verify code signature with monitor: %d"). What that monitor checks was not studied.
- **CoreTrust.** AMFI's kext can verify a CMS blob in the kernel (`_validateCoreTrust`, binary). That path, and the
  changes made to CoreTrust in the 27.4 beta, were not read to the end.
- **Builds not read.** macOS 27.3.0 was not at hand. What 27.2 does with a CMS blob that holds content was read
  in its Security framework, and not tried on a 27.2 machine.
- **The two newest rules.** [CS-02](#cs-02-an-executable-not-signed-as-a-main-binary) and [SN-03](#sn-03-a-cms-blob-with-content-attached) were calibrated on one Mac, not on the malware corpus.

## 14. Sources

- xnu-12377.121.6: `bsd/kern/mach_loader.c` (`parse_machfile`, `load_segment`, `load_main`, `load_unixthread`,
  `load_dylinker`, `load_code_signature`, `pie_required`), `bsd/kern/mach_fat.c` (`fatfile_getarch`,
  `fatfile_validate_fatarches`), `bsd/kern/kern_exec.c` (`exec_mach_imgact` cputype check), `bsd/kern/ubc_subr.c`
  (`cs_validate_codedirectory`, `cs_validate_csblob`, entitlement slot checks).
- dyld-1378: `common/MachOFile.cpp` (`isMachO`, `forEachLoadCommand`, `validSegments`, `FatFile::isValidSlice`,
  `forEachSlice`, `entryAddrRegisterIndexForThreadCmd`, `enforceFormat`), `common/MachOAnalyzer.cpp`
  (`validLoadCommands`, `validLinkedit`, `validEmbeddedPaths`, `validMain`), `common/MachOLoaded.cpp`
  (`getLinkEditLoadCommands`), `mach_o/Image.cpp` (`isValidLinkeditLayout`).
- Security-61901.120.67: `OSX/libsecurity_utilities/lib/macho++.cpp` (`Universal::Universal`,
  `MachO::validateStructure`, `findArch`), `OSX/libsecurity_codesigning/lib/StaticCode.cpp` (`validateExecutable`,
  `validateDirectory`, `verifySignature`, `isAppleDeveloperCert`), `codedirectory.cpp` (`checkIntegrity`),
  `machorep.cpp` (`signingLimit`), `reqinterp.cpp` (`appleSigned`, `appleAnchored`, `certFieldGeneric`),
  `legacydevid.cpp` (`meetsDeveloperIDLegacyAllowedPolicy`), `csutilities.cpp` (`isAppleCA`,
  `certificateHasField`); and, as the repository's main branch has them, `OSX/libsecurity_smime/lib/tsaSupport.c`
  (`SecTSAValidateTimestamp`, `convertGeneralizedTimeToCFAbsoluteTime`), `cmssiginfo.c`
  (`SecCmsSignerInfoVerifyUnAuthAttrsWithPolicy`).
- syspolicyd and libmis (`AppleMobileFileIntegrity.framework`) of 26B118, decompiled: `-[PolicyScanner init]`,
  `policyMatchForCode:`, `checkOpaqueSignatureForCode:`, `determineGKEvaluationTypeForArguments:`,
  `AMFIExecutionPreflight`, `-[AMFIPathValidator_macos validateWithError:]`, `-[AMFIRequirementsManager init]`,
  `matchIn` and its two lists.
- The 26B118 dyld shared cache and kernelcache, for the strings of section 10.1; Rosetta's
  `/usr/libexec/rosetta/runtime` strings.
- The kernelcaches and shared caches of 26B123, 26C91 and 26D5036l, compared function by function (section 11):
  the AMFI kext's `_cred_label_update_execve`, `csblobHasExecSegFlags` and `csblobDeclaresMainBinary`; Security's
  `SecStaticCode::validateDirectory` and `MachOBase::initCommands`; dyld's `UnsafeHeader::isMachO` and
  `isValidMachOStructure`.
- Hidden arm64 slice: the `-hideARM64` era `lipo`, LLVM bug 42343, dyld's "Look for one more slice", Security's
  "Hack alert" 15001604.
- In the wild: OSX/Keydnap (ESET, 2016; modified UPX), RustyAttr (Group-IB, 2024; xattrs), PyInstaller stealers
  (Jamf, 2025), MetaStealer (SentinelOne; obfuscated Go), "Characterizing tactics, techniques, and procedures in the
  macOS threat landscape" (Computers & Security, 2026; 57,636 samples).

## Glossary

| Term                   | Meaning                                                                                                                                                   |
|:-----------------------|:----------------------------------------------------------------------------------------------------------------------------------------------------------|
| ad hoc                 | A signature with a code directory and no signer: the `CS_ADHOC` flag, as `codesign -s -` writes it. Security takes it without a CMS blob                  |
| AMFI                   | AppleMobileFileIntegrity: a kernel extension that decides what may run and with which entitlements, and its userland daemon, `amfid`                      |
| cdhash                 | The hash of a code directory. It identifies the code: in trust caches, in notarization tickets, in the hash agility                                       |
| CMS blob               | The signer's signature, a CMS SignedData message under slot 0x10000. Its content is detached: it signs the code directory at slot 0                       |
| code directory         | The signed description of the code: an identifier, flags, a team identifier, one hash per page, one hash per sealed blob                                  |
| code limit             | The number of bytes of the image the page hashes cover. A signature should cover the image up to where the signature starts                               |
| DER entitlements       | The entitlements encoded in DER, at slot 7, beside the XML plist at slot 5. AMFI reads this form                                                          |
| Designated Requirement | The requirement a signature states for the code it signs. `codesign` reports whether the code satisfies it                                                |
| hash agility           | Two signed attributes of the CMS blob that bind every code directory of the signature: the cdhashes plist and its v2 form                                 |
| linker signed          | An ad-hoc signature the linker wrote: `CS_LINKER_SIGNED`. Every arm64 build has one                                                                       |
| MACF                   | The kernel's Mandatory Access Control Framework: hooks that policy modules answer. AMFI is one such module                                                |
| quarantine             | An extended attribute set on files that came from elsewhere. It is the first thing that decides whether Gatekeeper looks                                  |
| slice                  | One architecture's Mach-O inside a universal file                                                                                                         |
| special slot           | A hash in a code directory that seals another blob of the signature: the requirements, the entitlements, the constraints                                  |
| strict validation      | The checks `codesign --strict` adds. Among them: bytes past the image, a code limit that is not at the signature, an image that `__LINKEDIT` does not end |
| superblob              | The container of a signature: an index of slots, then the blobs                                                                                           |
| trust cache            | A list of cdhashes the kernel takes as Apple's own, without a certificate chain                                                                           |
| universal file         | Several slices behind a table, the fat header. Also called a fat file                                                                                     |
