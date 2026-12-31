class Autol < Formula
  desc "Deterministic runtime and compiler for autonomous AI/human enterprises"
  homepage "https://github.com/Metareignity/autol"
  version "0.1.0"
  license all_of: ["Apache-2.0", "FSL-1.1-Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/Metareignity/autol/releases/download/v0.1.0/edsc-v0.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "0d74caad3a9e2d69650b66096f058d0b56038fed9c3e6aa4ac35d65c1174d10f"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Metareignity/autol/releases/download/v0.1.0/edsc-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "6bd1f8fe17f88b0f860108794539e2ed5cf588d17a94cf0a1acc8a51f9666979"
    end
  end

  def install
    bin.install "edsc"
    doc.install "README.md", "NOTICE"
  end

  test do
    assert_match "edsc", shell_output("#{bin}/edsc --help")
  end
end
