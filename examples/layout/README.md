# Layout

One patch set split across several files, patching the demo app in `demo/app.c`. The example is a single
binary:

```sh
cargo run -q --manifest-path examples/layout/Cargo.toml
```

It applies the `release-2` composite to a copy of the app, then the `banner` patch alone, prints the `Report`,
re-signs the copy and runs it before and after.

```text
patches.toml            rules = "rules", data = "data", include = [...], the `release-2` composite
net.toml                timeout, keepalive
legacy.toml             timeout (clashes with net.toml's)
patches/log.toml        log-level
patches/ui/banner.toml  banner, reads rules/banner.yar and data/banner.txt
experimental.toml       pool-limit, debug-menu: never included
rules/  data/           the `@` files
```

| `patches.toml` entry | Shows |
|---|---|
| `"net.toml"` | a file: its patches come in under their own names |
| `"patches"` | a folder: every `.toml` file below it, subfolders too |
| `"legacy.toml"` | its `timeout` is not the `timeout` of `net.toml`: only one of them can be a constant under that name |
| `{ legacy-timeout = "legacy.toml::timeout" }` | the rename that settles it: that patch is `LEGACY_TIMEOUT`, and `timeout` stays `net.toml`'s |
| `"experimental.toml::pool-limit"` in `release-2` | one patch of a file that is not included: no constant of its own, nothing else of the file is compiled |

The constants `build.rs` generates are the names `patches.toml` sees:

| Constant | From |
|---|---|
| `TIMEOUT`, `KEEPALIVE` | `net.toml` |
| `LOG_LEVEL` | `patches/log.toml` |
| `BANNER` | `patches/ui/banner.toml` |
| `LEGACY_TIMEOUT` | `legacy.toml`, renamed |
| `RELEASE_2` | `patches.toml`: `timeout`, `legacy-timeout`, `log-level` and `experimental.toml::pool-limit` |

The `Report` names the patch of the file that is not included `experimental.toml::pool-limit`, the path relative
to `patches.toml`. `banner` sets no `rules` or `data`: it reads `banner.yar` and `banner.txt` from the folders
`patches.toml` sets, not from beside itself.

`debug-menu` has no constant and is never applied, and `demo/app.c` shows `debug menu: 0` before and after. The
build script only has to call `bytra_build::compile("patches.toml")`: it follows the includes itself and reruns
when any of the files or folders change.

The example runs on macOS only, with the same signing and Rosetta caveats as the [basics](../basics/README.md)
examples.
