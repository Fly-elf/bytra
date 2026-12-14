//! Compiles a TOML patch file into Rust constants from a build script, for the [`bytra`] runtime.
//!
//! [`compile`] checks every patch and fails the build, at file, line and column, on any mistake;
//! [`include_patches!`] then brings in one constant per patch or composite. Keep `bytra` and
//! `bytra-build` on the same version: the generated code does not compile otherwise. A large patch
//! file can be [split across files](#several-patch-files). The build script runs on macOS hosts;
//! Windows is not supported.
//!
//! `Cargo.toml`:
//!
//! ```toml
#![doc = concat!("[dependencies]\nbytra = \"", env!("CARGO_PKG_VERSION"), "\"\n")]
#![doc = concat!("[build-dependencies]\nbytra-build = \"", env!("CARGO_PKG_VERSION"), "\"")]
//! ```
//!
//! `build.rs`:
//!
//! ```no_run
//! fn main() -> Result<(), bytra_build::Error> {
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! `src/main.rs`, then applying the patches with [`bytra::Patcher`]:
//!
//! ```ignore
//! mod patches {
//!     bytra::include_patches!(); // pub const DISABLE_UPDATE_CHECK: &bytra::Patch, …
//! }
//! ```
//!
//! # The patch file
//!
//! `patches.toml`, next to `Cargo.toml`. Each table is one patch, or a [composite](#composites) of
//! patches:
//!
//! ```toml
//! [disable-update-check]                    # name: constant DISABLE_UPDATE_CHECK
//! description = "Skip the update check."    # doc comment of the constant
//! arch = "arm64"                            # slices to patch
//! segment = "__TEXT,__text"                 # where in the slice to search
//! signature = "FD 7B BF A9 ?? ?? ?? 94"     # bytes to find
//! offset = 4                                # where to write, from the match start
//! data = "1F 20 03 D5"                      # bytes to write (or `asm`, below)
//! matches = 1                               # matches each slice must have
//! skip_unmatched = true                     # a slice with no match is skipped, not an error
//! ```
//!
//! Only `signature` (or [`address`](#patching-at-an-address)) and one of `data` or `asm` are
//! required. The constant is the name in upper
//! case with `-` turned into `_`; a name starts with a letter or `_` and holds only letters,
//! digits, `_` and `-`.
//!
//! ## Signatures
//!
//! A string is a YARA pattern, or a [file](#files) when it starts with `@`; a one-key table says
//! what its value is.
//!
//! | Form | `signature` | Finds |
//! |---|---|---|
//! | [hex] | `"48 8B ?? 08"` | `48 8B`, any byte, `08` |
//! | [hex] | `"E8 [4] ( 74 \| 75 )"` | `E8`, any 4 bytes, then `74` or `75` |
//! | [text] | `'"(Beta)"'` | the text `(Beta)` |
//! | [regex] | `'/v[0-9]+\.[0-9]+/'` | `v1.2`, `v10.0`, … |
//! | hex | `{ hex = "48 8B ?? 08" }` | as the hex string |
//! | text | `{ text = "(Beta)" }` | the text `(Beta)`, nothing to quote or escape |
//! | regex | `{ regex = 'https?://[a-z.]+' }` | `http://acme.example`, …: the body alone, `/` needs no escape |
//! | number | `{ u32 = 0xac3e0002 }` | the bytes `02 00 3E AC`, little-endian |
//! | number | `{ u64 = "0xffff_0000_0000_0001" }` | its 8 bytes, little-endian |
//! | rule file | `"@banner.yar"` | what the file's only rule finds |
//! | rule file | `"@banner.yar::release_banner"` | what its rule `release_banner` finds |
//! | rule file | `{ file = "banner.yar::release_banner" }` | as `"@banner.yar::release_banner"` |
//! | [rule] | `{ rule = '''rule beta { … }''' }` | what the rule finds |
//!
//! Hex may also be written in braces, `"{ 48 8B ?? 08 }"`. Write text and regex strings in single
//! quotes, a TOML literal string, so their quotes and backslashes reach the pattern as written. A
//! regex's flags, as in `'/beta/i'`, exist only in the string form. Numbers take the values
//! described in [The bytes to write](#the-bytes-to-write).
//!
//! ### Rules
//!
//! A rule file holds one or more YARA rules: `::name` picks one, and without it the file must hold
//! exactly one. `{ rule }` holds one rule, best in a `'''…'''` string.
//!
//! ```yara
//! // rules/banner.yar
//! rule release_banner                          // "@banner.yar::release_banner"
//! {
//!     strings:
//!         $banner = "demo-app 1.0 (release)"   // its matches are the patch's
//!     condition:
//!         #banner == 1 and filesize < 1KB      // kept: no match counts unless it holds
//! }
//!
//! rule debug_banner                            // unused, but the whole file must be valid
//! {
//!     strings:
//!         $banner = "demo-app 1.0 (debug)"
//!     condition:
//!         #banner == 1
//! }
//! ```
//!
//! | In a rule | |
//! |---|---|
//! | patterns | one or more, at least one not `private`: the patch writes at the matches of every pattern that is not [`private`](#several-patterns-in-a-rule) |
//! | condition | kept: the matches count only when it holds; `filesize` is the size of the section or segment searched (each of a list on its own), or of the whole slice; `at` and `in` offsets count from the start of that area |
//! | other rules | cannot be referenced: the rule is taken out of its file and compiled alone |
//! | `global` rule, `private` rule | not allowed (a `private` pattern is fine) |
//! | `import`, `include` | not allowed anywhere in the file: no YARA modules are available |
//!
//! ### Several patterns in a rule
//!
//! A rule may have several patterns. The patch writes at every match of every pattern that is not
//! `private`; a `private` pattern only gates the rule through its condition: it is checked, never
//! written.
//!
//! ```yara
//! rule cdn_hosts
//! {
//!     strings:
//!         $context = "demo-app 1.0 (release)" private   // checked, never written
//!         $eu = "eu.cdn.demo.example"                   // written at
//!         $us = "us.cdn.demo.example"                   // written at
//!     condition:
//!         $context and ($eu or $us)
//! }
//! ```
//!
//! | | |
//! |---|---|
//! | where it writes | at each match of `$eu` and `$us`, never at `$context` |
//! | `offset`, `data` | the same for every pattern, so the patterns to write at should share a layout |
//! | `matches` | counts distinct offsets: two patterns matching at one offset are one place and one write |
//! | `at`, `in`, `filesize` | count from the start of the searched area, not of the file |
//! | no pattern that is not `private` | a build error at the rule's name: there is nothing to write at |
//! | string and typed signatures | always one pattern |
//!
//! ## Where the bytes go
//!
//! `data` is written `offset` bytes from the start of each match:
//!
//! ```text
//! signature = "E8 ?? ?? ?? ?? 84 C0"   offset = 5   data = "31 C0"
//!
//! before   E8 10 20 30 40 84 C0
//! after    E8 10 20 30 40 31 C0
//!          ^              ^
//!          match start    +5
//!
//! signature = "C3"   offset = -2   data = "90 90"
//!
//! before   41 5C C3
//! after    90 90 C3
//!          ^     ^
//!          -2    match start
//! ```
//!
//! For a hex offset, use a string: `offset = "0x10"` or `"-0x10"`. The written bytes may reach past
//! the match, but must stay inside the slice.
//!
//! ## The bytes to write
//!
//! | `data` | Writes |
//! |---|---|
//! | `"1F 20 03 D5"` | the hex bytes |
//! | `{ hex = "1F 20 03 D5" }` | as the hex string |
//! | `{ text = "mirror.demo.internal" }` | its UTF-8 bytes, with no terminator |
//! | `{ u32 = 0xac3e0003 }` | `03 00 3E AC`: 4 bytes, little-endian |
//! | `{ u64 = 42 }` | `2A 00 00 00 00 00 00 00`: 8 bytes, little-endian |
//! | `"@banner.txt"` | the [file](#files), as it is; it must not be empty |
//! | `{ file = "banner.txt" }` | as `"@banner.txt"` |
//!
//! `expect` takes the same values, see [Checking the bytes first](#checking-the-bytes-first).
//!
//! `{ u32 }` and `{ u64 }`, here and in `signature` and `expect`, take an integer or a `"0x…"`
//! string, as does `address`, with `_` allowed between digits. TOML integers stop at `0x7fff_ffff_ffff_ffff`: write larger `u64`
//! values as a string. Negative or too large values are errors.
//!
//! `{ text }` adds no NUL: over a C string of the same length the old terminator stays; to shorten
//! one, end the text with `\u0000`, as in `{ text = "short\u0000" }`.
//!
//! <div class="warning">
//!
//! A file is written byte for byte, trailing newline included, and most editors end a text file
//! with one. Save it without (`printf 'text' > banner.txt`), or use `{ text }`.
//!
//! </div>
//!
//! ## Writing the bytes as assembly
//!
//! `asm` replaces `data`: the code is assembled when the build script runs, and its bytes are
//! written like `data`. It needs `arch`, or an [arch variant](#arch-variants), to know the
//! instruction set.
//!
//! ```toml
//! [trial-days-arm64]
//! arch = "arm64"
//! signature = "E0 00 80 52 C0 03 5F D6"    # mov w0, #7 ; ret
//! asm = '''
//! mov w0, #30
//! ret
//! '''
//!
//! [trial-days-x86_64]
//! arch = "x86_64"
//! signature = "B8 07 00 00 00 C3"          # mov eax, 7 ; ret
//! asm = '''
//! .att_syntax
//! movl $30, %eax
//! ret
//! '''
//! ```
//!
//! | | |
//! |---|---|
//! | `arch` | `"arm64"`, `"arm64e"`, `"arm64e.x1"` assemble as arm64; `"x86_64"`, `"x86_64h"` as x86-64 |
//! | x86-64 syntax | Intel without prefixes (`mov eax, 1`); `.att_syntax` on its first line switches that patch to AT&T |
//! | arm64 instructions | every instruction is accepted for every subtype, `pacibsppc` and `ldraa` included |
//! | self-contained | no `call`, `bl` or branch to anything outside the patch |
//! | labels | local to each patch: two patches may both define `.Lend:` |
//! | string | write it as a literal string (`'''…'''`), so `\` stays as written and errors point at their line |
//! | file | `asm = "@verbose.s"` or `{ file = "verbose.s" }`, read from the [`data`](#files) folder |
//!
//! ### Requirement
//!
//! The assembler is `llc` from rustup's `llvm-tools` component, looked up in the toolchain that
//! runs the build. Without it the build fails; install it once with either of:
//!
//! ```sh
//! rustup component add llvm-tools
//! ```
//!
//! ```toml
//! # rust-toolchain.toml
//! [toolchain]
//! components = ["llvm-tools"]
//! ```
//!
//! ### Assembly errors
//!
//! Each line is reported where the `asm` value starts, except an assembly error, which points at
//! its line and column in the string (at the start of the string when it holds `\` escapes) or in
//! the file.
//!
//! ```text
//! patches.toml:6:3: invalid instruction mnemonic 'bogus'
//! data/verbose.s:2:3: unrecognized instruction mnemonic
//! patches.toml:9:7: `asm` assembles to no bytes
//! patches.toml:14:7: `asm` calls or branches outside itself: only self-contained code is supported
//! patches.toml:19:7: `asm` leaves its section: write only the code to patch in
//! patches.toml:3:1: `asm` needs `arch`
//! patches.toml:1:2: missing `data` or `asm`
//! patches.toml:5:1: `data` and `asm` exclude each other
//! patches.toml:4:7: `llc` not found at `…/bin/llc`: run `rustup component add llvm-tools`, or add `components = ["llvm-tools"]` to `rust-toolchain.toml`
//! ```
//!
//! ## Files
//!
//! A value starting with `@`, or a `{ file }` table, names a file. Two settings at the top of the
//! patch file, before the first patch, give the folders such paths start from:
//!
//! ```toml
//! rules = "rules"                              # signature files: rules/…
//! data = "data"                                # data, expect and asm files: data/…
//!
//! [release-banner]
//! signature = "@banner.yar::release_banner"    # rule release_banner of rules/banner.yar
//! data = "@banner.txt"                         # data/banner.txt
//! ```
//!
//! | Setting | Folder of | Default |
//! |---|---|---|
//! | `rules` | `signature` files | the patch file's folder |
//! | `data` | `data`, `expect` and `asm` files | the patch file's folder |
//!
//! The folders are relative to the patch file's folder; a file brought in by `include` inherits
//! them, see [Folders for `rules` and `data`](#folders-for-rules-and-data). Files are read when the
//! build script runs, each once however many patches name it, and cargo reruns the build script when
//! one changes. `rules`, `data` and `include` cannot name a patch.
//!
//! ## Which slices
//!
//! ```toml
//! arch = "arm64"
//! ```
//!
//! | `arch` | Patches |
//! |---|---|
//! | none | every slice |
//! | `"arm64"` | every arm64 slice: `arm64`, `arm64e`, `arm64e.x1` |
//! | `"x86_64"` | every x86-64 slice: `x86_64`, `x86_64h` |
//! | `"arm64e"`, `"arm64e.x1"`, `"x86_64h"` | only slices of that subtype |
//!
//! `asm` and `address` need an `arch`, or an [arch variant](#arch-variants).
//!
//! With variants, each slice is served by the most specific variant that selects it, a subtype over
//! its family, and by no other. With `[protocol-magic.arm64]` and `[protocol-magic."arm64e.x1"]`,
//! as in [Arch variants](#arch-variants):
//!
//! | Slice | Served by |
//! |---|---|
//! | arm64, arm64e | `arm64` |
//! | arm64e.x1 | `arm64e.x1` |
//! | x86_64, x86_64h | none: left alone |
//!
//! A patch that serves no slice of the target fails with [`PatchErrorKind::NotApplicable`] when
//! the patches are applied.
//!
//! ## Arch variants
//!
//! One patch, one constant, a different recipe per architecture. A `[name.<arch>]` sub-table is a
//! variant; the keys written on the patch itself are shared by every variant.
//!
//! ```toml
//! [verbose-logs]
//! description = "log_is_verbose() always returns true"   # on the patch only
//! segment = "__TEXT,__text"                              # shared: every variant gets it
//!
//! [verbose-logs.arm64]                                   # applies to arm64 slices only
//! signature = "08 ?? ?? ?? 08 ?? ?? 39 1F 05 00 71"
//! asm = '''
//! mov w0, #1
//! ret
//! '''
//!
//! [verbose-logs.x86_64]                                  # applies to x86-64 slices only
//! signature = "55 48 89 E5 0F B6 47 ?? 3C 01"
//! asm = '''
//! mov eax, 1
//! ret
//! '''
//! ```
//!
//! A variant's own keys replace the shared ones of the same name, key by key. An empty variant is
//! the shared keys alone. A subtype is quoted, since a bare dot would nest tables:
//!
//! ```toml
//! [protocol-magic]
//! segment = "__TEXT,__const"
//! signature = { u32 = 0xac3e0002 }
//! data = { u32 = 0xac3e0003 }
//! matches = 2                         # shared default
//!
//! [protocol-magic.arm64]              # nothing of its own: the shared keys as they are
//!
//! [protocol-magic."arm64e.x1"]        # quoted: unquoted, the dot nests tables
//! matches = 1                         # replaces the shared `matches`
//! ```
//!
//! | Rule | |
//! |---|---|
//! | variant name | an `arch` value: `arm64`, `x86_64`, `arm64e`, `"arm64e.x1"`, `x86_64h`; any other table is an error |
//! | each variant | the shared keys with its own on top, and must be a valid patch with `arch` set to its name: `signature` or `address`, `data` or `asm`, and the usual exclusions |
//! | locator | a shared `signature` with a variant `address` fails; so does a shared `segment`, `offset`, `matches` or `skip_unmatched` with a variant `address`, at the shared key |
//! | `arch` | not allowed on the patch or in a variant: the names are the arches |
//! | `description` | on the patch only |
//! | applies to | only the arches listed: `verbose-logs` above leaves a slice of another arch alone |
//!
//! ### Dotted keys
//!
//! A short variant needs no sub-table: `<arch>.<key>` on the patch is the same variant.
//!
//! ```toml
//! [verbose-logs]
//! description = "log_is_verbose() always returns true"
//! segment = "__TEXT,__text"
//! arm64.signature = "08 ?? ?? ?? 08 ?? ?? 39 1F 05 00 71"
//! arm64.asm = '''
//! mov w0, #1
//! ret
//! '''
//! x86_64.signature = "55 48 89 E5 0F B6 47 ?? 3C 01"
//! x86_64.asm = '''
//! mov eax, 1
//! ret
//! '''
//! ```
//!
//! This is `[verbose-logs.arm64]` and `[verbose-logs.x86_64]` with the same keys, under the same
//! rules. A subtype is quoted, `"arm64e.x1".matches = 1`, and one arch written both ways is a
//! duplicate key.
//!
//! Errors in a variant name it, as in [Errors](#errors).
//!
//! ## Where to search
//!
//! ```toml
//! segment = "__TEXT"                                # one segment
//! segment = "__TEXT,__text"                         # one section: "SEGMENT,section"
//! segment = ["__TEXT,__text", "__DATA"]             # several, segments and sections mixed
//! ```
//!
//! | `segment` | Searched |
//! |---|---|
//! | none | the whole slice |
//! | `"__TEXT"` | the whole segment |
//! | `"__TEXT,__text"` | that section only |
//! | an array | every entry present in the slice; none present fails when the patches are applied |
//!
//! An entry that overlaps an earlier one is an error, reported at the later entry:
//!
//! | `segment` | Error |
//! |---|---|
//! | `["__TEXT", "__TEXT,__text"]` or `["__TEXT,__text", "__TEXT"]` | the section lies inside a segment already listed |
//! | `["__TEXT,__text", "__TEXT,__text"]` | the same entry twice |
//! | `["__TEXT,__text", "__TEXT,__const"]` | fine: two sections of one segment |
//!
//! Entries are checked in order and only the first bad one is reported. A name must not be empty:
//! `""`, `",x"` and `"x,"` are rejected.
//!
//! ## How many matches
//!
//! ```toml
//! matches = "first"
//! skip_unmatched = true
//! ```
//!
//! | `matches` | Each slice needs | Written |
//! |---|---|---|
//! | `"all"` (default) | at least 1 match | every match |
//! | `"first"` | at least 1 match | the match at the lowest offset |
//! | `2` | exactly 2 matches | every match |
//!
//! A match is a distinct offset: two patterns of a [rule](#several-patterns-in-a-rule) matching at
//! one offset count once. With `skip_unmatched = true` a slice with no match is skipped instead of
//! failing;
//! [`bytra::Patcher::skip_unmatched`] does the same for every patch.
//!
//! ## Patching at an address
//!
//! `address` replaces `signature`: `data` is written at a fixed virtual address, the one a
//! disassembler shows, with nothing to search for.
//!
//! ```toml
//! [client-limit-arm64]
//! arch = "arm64"                 # required: one patch per architecture
//! address = 0x1_0010_0000        # integer or "0x…" string
//! data = { u32 = 64 }
//! ```
//!
//! | Key | With `address` |
//! |---|---|
//! | `arch` | required: the same address is a different place in each slice |
//! | `signature`, `segment`, `offset`, `matches`, `skip_unmatched` | not allowed: there is nothing to search or count |
//! | `data` or `asm`, `expect` | as in any patch |
//!
//! The address must lie in bytes the file holds: a zero-filled area such as `.bss` is not, and
//! fails when the patches are applied.
//!
//! | Locate with | When |
//! |---|---|
//! | `signature` | the app updates: the code is found wherever a new build moves it |
//! | `address` | one known build, or no pattern identifies the bytes, as for a constant in a data segment |
//!
//! An address changes with every build of the target: pair it with
//! [`expect`](#checking-the-bytes-first), so another build fails instead of being corrupted.
//!
//! ## Composites
//!
//! A table with `patches` is a composite: one name and one constant for a set of other patches of
//! the file, applied together.
//!
//! ```toml
//! [client-limit]                               # ordinary patches, as above
//! signature = "3F 00 00 00"
//! data = "40"
//!
//! [retry-limit]
//! signature = "3F 00 00 01"
//! data = "41"
//!
//! [upstream-timeout]
//! signature = "3F 00 00 02"
//! data = "42"
//!
//! [hotfix-2-3-1]
//! description = "Limits raised in 2.3.1."      # doc comment of the constant
//! patches = ["client-limit", "retry-limit"]    # names of patches of this file
//!
//! [hotfix-2-3-2]
//! patches = ["hotfix-2-3-1", "upstream-timeout"]   # a composite may list composites
//! ```
//!
//! generates, besides the three patch constants:
//!
//! ```text
//! pub const HOTFIX_2_3_1: &bytra::Patch    // client-limit, retry-limit
//! pub const HOTFIX_2_3_2: &bytra::Patch    // client-limit, retry-limit, upstream-timeout
//! ```
//!
//! Pass them to [`bytra::Patcher::apply`] like any patch: `apply([patches::HOTFIX_2_3_2])`.
//!
//! | Rule | |
//! |---|---|
//! | keys | `description` and `patches` only; a table holding `patches` is a composite, so it cannot also hold patch keys |
//! | entries | names of a patch or composite the file sees, or `"other.toml::patch"` (see [Composite entries from other files](#composite-entries-from-other-files)); each at most once per list |
//! | nesting | a composite may list composites, to any depth, as long as they do not list each other in a circle |
//! | order | the leaves apply in the order the entries reach them, nested composites expanded in place |
//! | a patch reached twice | applied once: `["hotfix-2-3-1", "client-limit"]` writes `client-limit` one time |
//! | the children | stay patches of their own: their constants work alone, in `apply` or in other composites |
//! | the constant | named as a patch is, from the table name; patch and composite names share one namespace, so two that give the same constant are an error |
//! | the composite | adds no search, rule or bytes of its own: it only names the patches to apply |
//!
//! ### Applying a composite
//!
//! Which patches apply to a slice is still decided by each patch's [`arch`](#which-slices), so a
//! composite can cover several architectures: list one patch per arch and each target gets the ones
//! it has.
//!
//! | When applied | Result |
//! |---|---|
//! | a child selects no slice of the target | skipped, no error and no report entry: the target lacks its arch |
//! | no child selects a slice | fails with [`PatchErrorKind::NotApplicable`], the error naming the composite |
//! | a child fails otherwise (no match, wrong `expect`, …) | the usual error, naming the child |
//! | the same child is also passed to `apply` | it is a request of its own: its `NotApplicable` is not skipped |
//! | the report | one entry per patch and slice, as if the children had been passed one by one |
//!
//! With `arm64-limit` for `arch = "arm64"` and `x86-64-limit` for `arch = "x86_64"`, a composite of
//! both applies `arm64-limit` to an arm64 binary and skips `x86-64-limit`; `apply` of the child
//! `x86-64-limit` itself on that binary fails.
//!
//! ## Several patch files
//!
//! `include`, above the first patch, brings in the patches of other files, with paths relative to
//! the file that lists them. Beside `patches.toml` sit `net.toml`, `net-v1.toml` and a `patches/`
//! folder:
//!
//! ```toml
//! # patches.toml
//! rules = "rules"                                    # inherited by every included file
//! data = "data"
//! include = [
//!     "net.toml",                                    # a file: timeout, keepalive
//!     "patches",                                     # a folder: every .toml below it
//!     "net-v1.toml",                                 # its `timeout` would clash with net.toml's…
//!     { legacy_timeout = "net-v1.toml::timeout" },   # …so it comes in as `legacy_timeout`
//! ]
//!
//! [all-timeouts]
//! patches = ["timeout", "legacy_timeout"]            # a composite names what the file sees
//! ```
//!
//! generates one constant for each name `patches.toml` sees: `TIMEOUT`, `KEEPALIVE`, the patches of
//! `patches/`, `LEGACY_TIMEOUT` and `ALL_TIMEOUTS`.
//!
//! | `include` entry | Brings in |
//! |---|---|
//! | `"net.toml"` | every patch and composite of the file, under its own name |
//! | `"patches"` | every `.toml` file below the folder, subfolders too, in path order; names starting with `.` are skipped; the folder must hold one |
//! | `{ legacy_timeout = "net-v1.toml::timeout" }` | that patch alone, named `legacy_timeout`; its own name is hidden in this file, whichever entry brings it |
//!
//! <div class="warning">
//!
//! Include a sub-folder such as `patches`, never the package root (`"."` or `""` from a file beside
//! `Cargo.toml`): `Cargo.toml` is read as a patch file, and cargo scanning `target/` may rerun the
//! build script on every build.
//!
//! </div>
//!
//! ### Names
//!
//! There is no namespace: a file sees its own patches and composites, and those of the files it
//! includes, however deep. An included file never sees the names of the file that includes it. The
//! names of the patch file passed to [`compile`] are the constants.
//!
//! | In one file's view | Result |
//! |---|---|
//! | the same patch reached twice, through two entries | one patch |
//! | two different patches with one name | error at the entry that brings the second |
//! | a patch renamed by two entries of one file | error at the second rename |
//!
//! Without the rename, the build fails at the `"net-v1.toml"` entry, and says how to fix it:
//!
//! ```text
//! patches.toml:6:5: patch `timeout` is in `net.toml` and `net-v1.toml`; import one under another name: { new_name = "net-v1.toml::timeout" }
//! ```
//!
//! ### Folders for `rules` and `data`
//!
//! An included file sets [`rules` and `data`](#files) itself, relative to itself, or inherits them
//! from the file that includes it. In the example, `patches/ui/banner.toml` may write
//! `signature = "@banner.yar"`: it is read from `rules/`, beside `patches.toml`, not beside
//! `banner.toml`.
//!
//! | A file that sets no `rules` or `data` | Reads `@` files from |
//! |---|---|
//! | included by a file that sets it | the folder that file sets |
//! | included by one that sets none, itself included by one that does | the same, up the chain |
//! | no file up the chain sets it | its own folder |
//! | included by two files that set different folders | an error if it has `@` files of that kind: set it in the file |
//!
//! ### Composite entries from other files
//!
//! A composite entry may be `"file.toml::patch"`: a patch straight from a file, whether the file is
//! included or not. The path is relative to the file with the composite.
//!
//! ```toml
//! include = ["fixes.toml"]                        # client-limit, retry-limit
//!
//! [hotfix-2-3-2]
//! patches = [
//!     "client-limit",                             # a name of this file's view
//!     "experimental.toml::pool-limit",            # one patch of a file never included
//! ]
//! ```
//!
//! `pool-limit` gets no constant of its own, and only it is compiled of `experimental.toml`: its
//! other patches and their files are not read. The report and the errors of
//! [`bytra::Patcher::apply`] name it `experimental.toml::pool-limit`, the path relative to the
//! patch file's folder (`../x.toml` outside it).
//!
//! | Composite entry | Names |
//! |---|---|
//! | `"limit"` | a patch or composite in the view of the file holding the composite |
//! | `"fixes.toml::limit"` | `limit` in the view of `fixes.toml`: its own patches and what it includes |
//!
//! ## Checking the bytes first
//!
//! `expect` is what the patch assumes is there. Every write is checked before anything is written,
//! at an `address` or at each match plus `offset`.
//!
//! ```toml
//! [client-limit-arm64]
//! arch = "arm64"
//! address = 0x1_0010_0000
//! expect = { u32 = 63 }          # the bytes there now, any form of `data`
//! data = { u32 = 64 }            # the bytes to write
//! ```
//!
//! | The bytes at the write are | Result |
//! |---|---|
//! | `expect` | written |
//! | already `data` | not written; [`Status::AlreadyApplied`] once every write of the patch is like this, see [Applying twice](#applying-twice) |
//! | anything else | the patch fails with [`PatchErrorKind::ExpectMismatch`] and nothing is written |
//!
//! Without `expect` the same bytes are written again and the status stays `Applied`. `expect` may
//! be longer than `data`, to check the bytes around it. A shorter one leaves part of the write
//! unchecked, and the build warns:
//!
//! ```text
//! warning: app@0.1.0: patches.toml:10:10: `expect` is 2 bytes, shorter than the 4 bytes written
//! ```
//!
//! [`compile`] prints each warning as `cargo::warning=…`: it does not fail the build. The YARA-X
//! compiler's warnings on a signature are printed the same way, at the signature, for example
//! `slow pattern: this pattern may slow down the scan`.
//!
//! ### Applying twice
//!
//! A second run on a patched file is detected only if the locator finds the place again after the
//! write. A signature that covers the bytes the patch wrote stops matching once they change.
//!
//! ```toml
//! [covered]
//! signature = "E8 ?? ?? ?? 00 90"    # the write below replaces the `90`
//! offset = 5
//! expect = "90"
//! data = "CC"
//!
//! [uncovered]
//! signature = "E8 ?? ?? ?? 00 ??"    # `??` over the written byte: matches either way
//! offset = 5
//! expect = "90"
//! data = "CC"
//! ```
//!
//! | The patch has | Second run |
//! |---|---|
//! | `expect` and an `address` | [`Status::AlreadyApplied`] |
//! | `expect` and a signature with `??` over the written bytes, or an `offset` past the match | [`Status::AlreadyApplied`] |
//! | `expect` and a signature that covers the written bytes (`covered` above) | fails with [`PatchErrorKind::MatchCount`] (`found: 0`); `Skipped` with `skip_unmatched` |
//! | no `expect` | written again, `Applied`, where the locator finds the place; otherwise as the row above |
//!
//! # Keys
//!
//! | Key | Required | Value | Default |
//! |---|---|---|---|
//! | `signature` | one of `signature`, `address` | hex, `'"text"'`, `'/regex/'`, `"@file.yar"`, `"@file.yar::rule"`, or a table: `hex`, `text`, `regex`, `u32`, `u64`, `rule`, `file` | |
//! | `address` | one of `signature`, `address` | virtual address: integer or `"0x…"` string; needs `arch` or a variant; excludes `signature`, `segment`, `offset`, `matches`, `skip_unmatched` | |
//! | `data` | one of `data`, `asm` | hex bytes (`"90 90"`), `"@file"`, or a table: `hex`, `text`, `u32`, `u64`, `file` | |
//! | `expect` | no | as `data`: the bytes that must be at each write before it is made | |
//! | `asm` | one of `data`, `asm` | assembly source, `"@file.s"` or `{ file }`; needs `arch` or a variant | |
//! | `offset` | no | integer, or string `"0x10"`, `"-0x10"` | `0` |
//! | `arch` | no; not with variants | `"arm64"`, `"arm64e"`, `"arm64e.x1"`, `"x86_64"`, `"x86_64h"` | every slice |
//! | `segment` | no | `"SEGMENT"`, `"SEGMENT,section"`, or an array of them | whole slice |
//! | `matches` | no | `"all"`, `"first"` or integer ≥ 1 | `"all"` |
//! | `skip_unmatched` | no | `true` or `false` | `false` |
//! | `description` | no; on the patch or composite only | string | |
//! | `patches` | makes the table a [composite](#composites); then the only other key is `description` | array of names of patches or composites of the file, none twice | |
//! | `[name.<arch>]` | no | an [arch variant](#arch-variants): `arm64`, `x86_64`, `arm64e`, `"arm64e.x1"` or `x86_64h`, holding any of the keys above but `arch` and `description` | |
//!
//! Any other key is an error, and a composite takes no key but `description` and `patches`. Above the first patch the file may set `rules` and `data`, see
//! [Files](#files), and `include`, see [Several patch files](#several-patch-files).
//!
//! # Errors
//!
//! ```toml
//! [disable-update-check]
//! arch = "arm65"
//! signature = "FD 7B BF A9"
//! data = "1F 20 03 D"
//! macthes = 1
//! ```
//!
//! fails the build with:
//!
//! ```text
//! patches.toml:2:8: unknown arch `arm65`
//! patches.toml:4:8: invalid hex in `data`: `D` has an odd number of hex digits
//! patches.toml:5:1: unknown key `macthes`
//! ```
//!
//! Mistakes in `address` and `expect` read the same way:
//!
//! ```toml
//! [client-limit]
//! signature = "3F 00 00 00"
//! address = 0x100100000
//! offset = 4
//! expect = "3F 0"
//! data = { u32 = 64 }
//!
//! [unplaced]
//! data = "40"
//! ```
//!
//! ```text
//! patches.toml:5:10: invalid hex in `expect`: `0` has an odd number of hex digits
//! patches.toml:3:1: `signature` and `address` exclude each other
//! patches.toml:3:1: `address` needs `arch`
//! patches.toml:4:1: `address` excludes `offset`
//! patches.toml:8:2: missing `signature` or `address`
//! ```
//!
//! In an [arch variant](#arch-variants), an error that comes from combining the shared keys with
//! the variant's names the variant:
//!
//! ```toml
//! [client-limit]
//! signature = "1F FD 00 71"             # shared by the variants
//! data = "1F 01 01 71"
//!
//! [client-limit.arm64]
//! address = 0x100004a3c
//!
//! [client-limit.x86_64]
//! arch = "x86_64"
//!
//! [client-limit.armv7]
//! signature = "00 00"
//! ```
//!
//! ```text
//! patches.toml:11:15: `armv7` is not an arch variant: use `arm64`, `x86_64`, `arm64e`, `"arm64e.x1"` or `x86_64h`
//! patches.toml:6:1: `signature` and `address` exclude each other (variant `arm64`)
//! patches.toml:9:1: a variant takes its arch from its name: remove `arch`
//! ```
//!
//! A [composite](#composites) is read first for its form, every mistake at its own place:
//!
//! ```toml
//! [hotfix]
//! patches = ["client-limit", "retry-limit", "client-limit"]
//! owner = "me"
//!
//! [unplanned]
//! patches = []
//!
//! [names]
//! patches = ["client-limit", 7, "other.toml::"]
//!
//! [loose]
//! patches = "client-limit"
//! ```
//!
//! ```text
//! patches.toml:2:43: `patches` lists `client-limit` twice
//! patches.toml:3:1: a composite holds only `description` and `patches`: remove `owner`
//! patches.toml:6:11: `patches` must not be empty
//! patches.toml:9:28: `patches` must be an array of patch names
//! patches.toml:9:31: `other.toml::` needs both a file and a patch name: `file.toml::patch`
//! patches.toml:12:11: `patches` must be an array of patch names
//! ```
//!
//! Once the keys of the file are valid, the names are checked against the patches and composites
//! of the file, at the entry:
//!
//! ```toml
//! [hotfix]
//! patches = ["client-limit", "retry-limt"]    # a typo
//!
//! [ping]
//! patches = ["pong", "retry-limit"]
//!
//! [pong]
//! patches = ["ping"]                          # closes the circle
//! ```
//!
//! ```text
//! patches.toml:10:28: unknown patch `retry-limt`
//! patches.toml:16:12: composites form a cycle: ping → pong → ping
//! ```
//!
//! | Composite problem | Reported at |
//! |---|---|
//! | a key other than `description`, `patches`, sub-tables included | the key |
//! | `patches` not an array, or an entry not a string | the value, or the entry |
//! | `patches = []` | the value |
//! | `"file.toml::"`, `"::patch"` | the entry |
//! | a name listed twice in one list | the second entry |
//! | a bare name that is no patch or composite the file sees | the entry, once for each entry naming it |
//! | a cycle, a composite listing itself included (`a → a`) | the entry that closes it, once per cycle |
//!
//! [Several patch files](#several-patch-files) add their own, each at the entry that causes it, in
//! the file that holds it. First every file is found and read:
//!
//! ```toml
//! # patches.toml
//! include = [
//!     "nope.toml",                          # no such file
//!     "empty",                              # a folder without a .toml
//! ]
//! ```
//!
//! ```text
//! patches.toml:2:5: cannot read `nope.toml`: No such file or directory (os error 2)
//! patches.toml:3:5: `empty` holds no `.toml` file
//! ```
//!
//! Then the names are resolved:
//!
//! ```toml
//! # patches.toml
//! include = [
//!     { first = "net.toml::timeout" },
//!     { second = "net.toml::timeout" },     # the same patch, renamed twice
//!     { limit = "net.toml::limt" },         # net.toml has no `limt`
//! ]
//! ```
//!
//! ```text
//! patches.toml:3:7: patch `timeout` of `net.toml` is renamed twice: `first` and `second`
//! patches.toml:4:15: no patch `limt` in `net.toml`
//! ```
//!
//! | `include` problem | Reported at |
//! |---|---|
//! | not an array, `[]`, or an entry that is no string or one-key table | the value, or the entry |
//! | a rename with a key `rules`, `data` or `include`, a value that is no `"file.toml::patch"` string, or with several keys | the key, the value or the entry |
//! | a file or folder missing or unreadable, a folder with no `.toml` file | the entry (the value of a rename) |
//! | a cycle of `include` entries and renames: `a.toml → b.toml → a.toml` | the entry that closes it, once per cycle |
//! | two patches with one name, a patch renamed twice | the entry that brings the second, the second rename's key |
//! | a rename or `"file.toml::patch"` naming no patch of the file | the value |
//! | a file inheriting `rules` or `data` from two files with different folders | the entry that brings the second |
//! | a syntax or key error in an included file | its own file, line and column |
//!
//! The files the patches name are read only once every patch file is valid. Their problems
//! are reported where they are:
//!
//! | Problem | Reported at |
//! |---|---|
//! | file missing, unreadable or empty, `.yar` or `.s` file not UTF-8 | the value naming it, once |
//! | no rule, several rules, no rule of that name | the value naming the file |
//! | syntax error, `import`, `include` in a `.yar` file | their line and column in the file, once |
//! | `global` rule, `private` rule, no pattern that is not `private` | the rule's name in the file |
//! | invalid pattern, reference to another rule | its line and column in the file |
//! | any rule error in a `{ rule }` | its line and column inside the TOML string (its start when the error has no place or the string holds `\` escapes) |
//! | assembly error in a `.s` file | its line and column in the file |
//!
//! ```toml
//! rules = "rules"
//! data = "data"
//!
//! [release-banner]
//! signature = "@banner.yar::release_banner"
//! data = "@banner.txt"
//!
//! [protocol-magic]
//! signature = { rule = '''
//! rule magic {
//!   strings: $a = { 02 00 3E AC }
//!   condition: $a and magic_count
//! }
//! ''' }
//! data = { u32 = 0xac3e0003 }
//! ```
//!
//! with no `data/banner.txt`, and a rule `release_banner` whose only pattern is `private`, fails with:
//!
//! ```text
//! patches.toml:6:8: cannot read `data/banner.txt`: No such file or directory (os error 2)
//! patches.toml:12:21: unknown identifier `magic_count`: this identifier has not been declared
//! rules/banner.yar:1:6: a rule needs a pattern that is not `private`: the patch writes at their matches
//! ```
//!
//! The patch file comes first, then the included patch files in the order `include` reaches them,
//! then each other file in the order the patches name it; within a file, by line and column.
//!
//! # Logging
//!
//! [`compile`] logs through the [`log`] facade and is silent until `build.rs` installs a logger.
//! With [`env_logger`], for instance:
//!
//! ```ignore
//! fn main() -> Result<(), bytra_build::Error> {
//!     env_logger::init();
//!     bytra_build::compile("patches.toml")
//! }
//! ```
//!
//! ```text
//! RUST_LOG=bytra_build=debug cargo build -vv
//! ```
//!
//! | Level | Shows |
//! |---|---|
//! | `info` | one line per call: `compiling patches.toml into <OUT_DIR>` |
//! | `debug` | what explains a failure: patches and scopes found, files written, diagnostics count |
//! | `trace` | the flow: each patch parsed, each generated rule |
//!
//! Filter by crate, as above: the YARA compiler behind `bytra-build` also logs through `log`, and an
//! unfiltered `debug` floods the output with its code generation. Cargo shows a build script's
//! output only with `-vv`, or when the script fails. All log texts, `info` included, are meant for
//! reading and may change in any release; do not parse them.
//!
//! [`env_logger`]: https://docs.rs/env_logger
//! [`log`]: https://docs.rs/log
//! [hex]: https://virustotal.github.io/yara-x/docs/writing_rules/hex-patterns/
//! [text]: https://virustotal.github.io/yara-x/docs/writing_rules/text-patterns/
//! [regex]: https://virustotal.github.io/yara-x/docs/writing_rules/regular-expressions/
//! [rule]: https://virustotal.github.io/yara-x/docs/writing_rules/anatomy-of-a-rule/
#![doc = concat!("[`bytra`]: https://docs.rs/bytra/", env!("CARGO_PKG_VERSION"), "/bytra/")]
#![doc = concat!(
    "[`bytra::Patcher`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html"
)]
#![doc = concat!(
    "[`bytra::Patcher::skip_unmatched`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html#method.skip_unmatched"
)]
#![doc = concat!(
    "[`Status::AlreadyApplied`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/enum.Status.html#variant.AlreadyApplied"
)]
#![doc = concat!(
    "[`PatchErrorKind::ExpectMismatch`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/enum.PatchErrorKind.html#variant.ExpectMismatch"
)]
#![doc = concat!(
    "[`PatchErrorKind::MatchCount`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/enum.PatchErrorKind.html#variant.MatchCount"
)]
#![doc = concat!(
    "[`PatchErrorKind::NotApplicable`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/enum.PatchErrorKind.html#variant.NotApplicable"
)]
#![doc = concat!(
    "[`bytra::Patcher::apply`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/struct.Patcher.html#method.apply"
)]
#![doc = concat!(
    "[`include_patches!`]: https://docs.rs/bytra/",
    env!("CARGO_PKG_VERSION"),
    "/bytra/macro.include_patches.html"
)]
mod asm;

mod api {
    mod compile;
    mod lower;

    pub use compile::compile;
}

mod diagnostic;
mod error;

mod codegen {
    mod generate;
    mod model;

    pub(crate) use generate::generate;
    pub(crate) use model::{
        Area, Composite, Family, Locator, Matches, Module, Patch, Place, Scope, Select, Subtype,
        Variant,
    };
}

mod config {
    mod model;
    mod parse;

    pub(crate) use model::{
        Arch, CompositeDef, Config, Content, Include, Locator, Matches, PatchDef, Place, Qualified,
        Reference, Settings, Signature, Spanned, Value, VariantDef,
    };
    pub(crate) use parse::parse;
}

mod patch {
    mod build;
    mod content;
    mod failures;
    mod files;
    mod model;
    mod names;
    mod paths;
    mod place;
    mod set;
    mod signature;
    mod tree;

    pub(crate) use crate::config::{Arch, Matches, Place};
    pub(crate) use model::{Composite, Locator, Patch, Scope, Variant};
    pub(crate) use set::PatchSet;
}

mod rules;

pub use api::compile;
pub use error::Error;

#[cfg(test)]
mod layer_tests {
    mod asm;
    mod codegen;
    mod config;
    mod patch;
    mod rules;
}
