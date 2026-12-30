class Zenpeek < Formula
  desc "Fast schema, stats, and hazard checks for Parquet, SQLite, Arrow, CSV, and JSONL"
  homepage "https://github.com/PedroACFerreira/ZenPeek"
  version "0.1.0"
  license any_of: ["MIT", "Unlicense"]

  # The all-zero checksums are placeholders. Replace them with the values in SHA256SUMS
  # once the release is published (see .github/RELEASE-CHECKLIST.md).
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  head do
    url "https://github.com/PedroACFerreira/ZenPeek.git", branch: "main"
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      zpeek = (buildpath/"zpeek").exist? ? buildpath/"zpeek" : Dir[buildpath/"*/zpeek"].first
      odie "zpeek binary not found in the release archive" unless zpeek
      bin.install zpeek
    end
  end

  test do
    ENV["ZPEEK_CACHE_DIR"] = (testpath/"cache").to_s
    (testpath/"people.csv").write("id,name,seats\n1,Ada,4\n2,Grace,7\n")
    assert_match "2 rows", shell_output("#{bin}/zpeek --llm people.csv")
    (testpath/"notes.pdf").write("%PDF-1.7\n")
    shell_output("#{bin}/zpeek notes.pdf 2>&1", 3)
    assert_match version.to_s, shell_output("#{bin}/zpeek --version")
  end
end
