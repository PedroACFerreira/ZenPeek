class Zenpeek < Formula
  desc "Fast schema, stats, and hazard checks for Parquet, SQLite, Arrow, CSV, and JSONL"
  homepage "https://github.com/PedroACFerreira/ZenPeek"
  version "0.1.1"
  license any_of: ["MIT", "Unlicense"]

  # Official v0.1.1 release SHA-256 digests from SHA256SUMS.
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "7a9575d5dca3c9622478592b39b9bf1348bc3690060b8e80e932ae8af3a87a47"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "b7b557707a7606c9e65d4c1ade9df05a4357ebb908a91d64da37c94f26440089"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "cbe4bff0cc153820f4d47acdcbfd1f1789d081aee3aef16007f4ae5c103ceacc"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "8dfeb6a0c4e017ca296d18bc1fe2ee03109828571c4121e38a0148eef25ce8f8"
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
