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
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_arm64.tar.gz"
      sha256 "eb520b0b77a90eb14b4c80a5ba1215d5b1da0ac47ba2ed7fba336407f9fa6eb9"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_amd64.tar.gz"
      sha256 "9891237759edfca531f36d4b27c3eebe43c2ce3b2c09d0e86a8ca8ab4f923420"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_arm64.tar.gz"
      sha256 "8b443695d8889e9f02a5194eee2c5c9e6e727cfc2cdb50be792b072e635bb842"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_amd64.tar.gz"
      sha256 "2bf46d5d5083927b4538d1755112546e7c1a6f4e2c3abdb29061442d11b26019"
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
