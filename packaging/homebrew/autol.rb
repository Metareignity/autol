class Autol < Formula
  desc "Deterministic runtime and compiler for autonomous AI/human enterprises"
  homepage "https://github.com/Metareignity/autol"
  version "0.2.0"
  license all_of: ["Apache-2.0", "FSL-1.1-Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/Metareignity/autol/releases/download/v0.2.0/edsc-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "ee070c0b4d2bb4a091025c7beca65a1a0f4a69c1264bbc9c7b09a10c4fbc808b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Metareignity/autol/releases/download/v0.2.0/edsc-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "2c3dad89b54a8f85168d0b856e855309b43ab9fb26eea6627aab66eca54b13f9"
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
