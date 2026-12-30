class Zenpeek < Formula
  desc "Fast schema, stats, and hazard checks for Parquet, SQLite, Arrow, CSV, and JSONL"
  homepage "https://github.com/PedroACFerreira/ZenPeek"
  version "0.1.0"
  license any_of: ["MIT", "Unlicense"]

  # Official v0.1.0 release SHA-256 digests from SHA256SUMS.
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0bcbe0bf040e8d5d3c521082f6c95ca3bd569805df7aa3cf56d28d67988007b8"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "fe1f43658957f3ae81b346a7fd9e1f81e5c9e8f6dcb798ae9fd6db330f79b31b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "575301d55e5a19b722e3181b918a8565964d810552c505d2a907b21aad227ed5"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenPeek/releases/download/v#{version}/zenpeek-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "2d8c920d1ca8707ae5f5c8ed1cd430c07797dc0ae711ea33dd3b7bb9a1073bf0"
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
