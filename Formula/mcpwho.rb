# Homebrew formula for the released binaries. Install with:
#
#   brew tap gmaique/mcpwho https://github.com/gmaique/mcpwho
#   brew trust gmaique/mcpwho   # Homebrew 7 and later
#   brew install mcpwho
#
# On a new release, change `version` and the four checksums, which are in the
# release's checksums.txt.
class Mcpwho < Formula
  desc "Small MCP gateway: Google sign-in, tool policy, credential pools, audit log"
  homepage "https://github.com/gmaique/mcpwho"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_arm64.tar.gz"
      sha256 "fe0736cd765c91b7974260438b7841379cd8ac7498c621116bc2459eb01c0bcc"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_amd64.tar.gz"
      sha256 "4f2227f99081829028eee3547d41e52f6990e4376af5e69ba88869cb1e6d3c31"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_arm64.tar.gz"
      sha256 "548d8616e65b8a875bf78d7bbb501d830974c96621749937c24bda0d3b7fcae8"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_amd64.tar.gz"
      sha256 "9826cafe03fb8186c3bf92bbd3e74d7e70e14d10683ffb7aee084d97a2508dfa"
    end
  end

  def install
    bin.install "mcpwho"
    pkgshare.install "mcpwho.example.yaml", "examples"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpwho version")
  end
end
