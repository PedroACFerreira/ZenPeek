# Release Checklist

Repository links are managed by `scripts/set-repo-url.sh` and currently point to `PedroACFerreira/ZenPeek`.

## 1. Before tagging

- [ ] `version` in `Cargo.toml` and `HomebrewFormula/zenpeek.rb` match the new version.
- [ ] `CHANGELOG.md` has a `## vX.Y.Z` section. The release notes are taken from it, and the workflow fails without it.
- [ ] Version labels in `site/index.html` are current.
- [ ] Benchmark numbers in `README.md`, `docs/BENCHMARKS.md`, `site/index.html`, and `assets/brand/` agree with each other.
- [ ] Local checks pass:

```bash
./scripts/set-repo-url.sh --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

- [ ] `ci.yml` is green on `main`. Start it once by hand to include macOS and Windows, which do not run on ordinary pushes.
- [ ] Optional: start `release.yml` by hand. It builds all six archives without publishing.

## 2. Tag

```bash
git tag -a vX.Y.Z -m "ZenPeek X.Y.Z"
git push origin vX.Y.Z
```

`release.yml` builds, checks, and publishes six archives plus `SHA256SUMS`:

- `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`
- `aarch64-apple-darwin`, `x86_64-apple-darwin`
- `x86_64-pc-windows-msvc`

macOS runners cost more than Linux ones on a private repository. Check the Actions budget before tagging if the repository is not public.

## 3. Update the Homebrew formula

`HomebrewFormula/zenpeek.rb` ships with all-zero checksums until the first release exists, so `brew install` fails until this step is done.

- [ ] Copy the macOS and Linux `musl` checksums from the release into the formula, then push to `main`:

```bash
gh release download vX.Y.Z -R PedroACFerreira/ZenPeek -p SHA256SUMS -O -
```

## 4. Test what users will run

```bash
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.sh | bash
zpeek --version && zpeek --doctor && zpeek --verify
```

- [ ] The installer reported "Checksum verified" and did not build from source.
- [ ] `brew install pedroacferreira/zenpeek/zenpeek` works.
- [ ] The PowerShell one-liner works on a Windows machine.
- [ ] The static build starts on an old distribution, such as a Debian 8 or CentOS 7 container.
- [ ] The project site loads and its social card appears in a link preview.
